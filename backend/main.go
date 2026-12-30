// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"
	"github.com/fkcurrie/utba-swarmmap/analytics"
	"github.com/fkcurrie/utba-swarmmap/contactcheck"
	"github.com/fkcurrie/utba-swarmmap/handlers"
	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/service"
	"github.com/fkcurrie/utba-swarmmap/store"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/genai"
)

var (
	version   = "dev"
	buildDate = "unknown"
)

// getEnv reads an environment variable with a fallback value.
func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func main() {
	// Initialize slog with JSON handler
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	ctx := context.Background()
	projectID := getEnv("GCP_PROJECT_ID", "utba-swarmmap")
	bucketName := getEnv("GCS_BUCKET_NAME", "utba-swarmmap-media")

	// Initialize Google OAuth2 configuration
	googleOAuthConfig := &oauth2.Config{
		ClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
		ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
		RedirectURL:  os.Getenv("GOOGLE_REDIRECT_URL"),
		Scopes: []string{
			"https://www.googleapis.com/auth/userinfo.email",
			"https://www.googleapis.com/auth/userinfo.profile",
		},
		Endpoint: google.Endpoint,
	}

	// Initialize Firestore client (supports named single-region DBs for single-project country pods)
	firestoreDB := strings.TrimSpace(getEnv("FIRESTORE_DATABASE_ID", "(default)"))
	if firestoreDB == "" {
		firestoreDB = "(default)"
	}
	slog.Info("Initializing Firestore client",
		"projectID", strings.ReplaceAll(strings.ReplaceAll(projectID, "\n", ""), "\r", ""), // #nosec G706
		"databaseID", strings.ReplaceAll(strings.ReplaceAll(firestoreDB, "\n", ""), "\r", "")) // #nosec G706
	if host := os.Getenv("FIRESTORE_EMULATOR_HOST"); host != "" {
		slog.Info("Using Firestore Emulator", "host", strings.ReplaceAll(strings.ReplaceAll(host, "\n", ""), "\r", "")) // #nosec G706
	}
	firestoreClient, err := firestore.NewClientWithDatabase(ctx, projectID, firestoreDB)
	if err != nil {
		slog.Error("Failed to create Firestore client", "error", err)
		os.Exit(1)
	}
	slog.Info("Firestore client initialized successfully")

	// Initialize Storage client
	slog.Info("Initializing Storage client")
	if host := os.Getenv("STORAGE_EMULATOR_HOST"); host != "" {
		slog.Info("Using Storage Emulator", "host", strings.ReplaceAll(strings.ReplaceAll(host, "\n", ""), "\r", "")) // #nosec G706
	}
	storageClient, err := storage.NewClient(ctx)
	if err != nil {
		slog.Error("Failed to create Storage client", "error", err)
		os.Exit(1)
	}
	slog.Info("Storage client initialized successfully")

	// Parse embedded HTML templates compiled into the binary
	templates, err := parseAppTemplates()
	if err != nil {
		slog.Error("Error parsing embedded templates", "error", err)
		os.Exit(1)
	}

	// Initialize our store
	dataStore := store.NewStore(firestoreClient, storageClient, bucketName)

	// Initialize services
	swarmService := service.NewSwarmService(dataStore)

	// Initialize LocationService (wrapped in geohash-rounded cache)
	var baseLocationService handlers.LocationService
	mapboxToken := strings.TrimSpace(os.Getenv("MAPBOX_ACCESS_TOKEN"))
	geoapifyKey := strings.TrimSpace(os.Getenv("GEOAPIFY_API_KEY"))
	switch {
	case geoapifyKey != "":
		baseLocationService = &handlers.GeoapifyLocationService{
			Client: &http.Client{Timeout: 10 * time.Second},
			APIKey: geoapifyKey,
		}
		slog.Info("Using Geoapify Location Service")
	case mapboxToken != "":
		baseLocationService = &handlers.MapboxLocationService{
			Client:      &http.Client{Timeout: 10 * time.Second},
			AccessToken: mapboxToken,
		}
		slog.Info("Using Mapbox Location Service")
	default:
		baseLocationService = &handlers.NominatimLocationService{
			Client: &http.Client{Timeout: 10 * time.Second},
		}
		slog.Info("Using Nominatim Location Service")
	}
	locationService := &handlers.CachedLocationService{
		Inner:      baseLocationService,
		Precision:  7,
		TTL:        24 * time.Hour,
		MaxEntries: 1000,
	}

	frontendAssetsURL := strings.TrimSpace(getEnv("FRONTEND_ASSETS_URL", ""))
	frontendAssetsURL = strings.TrimSuffix(frontendAssetsURL, "/")

	githubToken := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	githubRepo := strings.TrimSpace(os.Getenv("GITHUB_REPO"))
	if githubRepo == "" {
		githubRepo = "fkcurrie/utba-swarmmap"
	}

	if githubToken == "" {
		slog.Warn("GITHUB_TOKEN is not set; feedback submission will be disabled")
	} else {
		slog.Info("GitHub integration configured", "repo", githubRepo)
	}

	// Initialize AI Service via Google Gen AI SDK (Vertex AI backend, ADC credentials)
	var aiService handlers.AIService
	var speciesClassifier handlers.SpeciesClassifier
	geminiProjectID := getEnv("GEMINI_PROJECT_ID", "gca-gke-2025")
	geminiModel := getEnv("GEMINI_MODEL", "gemini-4-neon")
	geminiVisionModel := getEnv("GEMINI_VISION_MODEL", geminiModel)
	geminiLocation := getEnv("GEMINI_LOCATION", "global")
	speciesDailyCap := 200
	if rawCap := strings.TrimSpace(os.Getenv("MAX_AI_SPECIES_CHECKS_PER_DAY")); rawCap != "" {
		if parsed, parseErr := strconv.Atoi(rawCap); parseErr == nil && parsed > 0 {
			speciesDailyCap = parsed
		}
	}

	aiClient, err := genai.NewClient(ctx, &genai.ClientConfig{
		Backend:  genai.BackendVertexAI,
		Project:  geminiProjectID,
		Location: geminiLocation,
	})
	if err != nil {
		slog.Warn("Failed to initialize Vertex AI Gemini client, AI features will be disabled", "error", err)
	} else {
		aiService = &handlers.VertexAIService{
			Client: aiClient,
			Model:  geminiModel,
		}
		speciesClassifier = &handlers.VertexSpeciesClassifier{
			Client: aiClient,
			Model:  geminiVisionModel,
		}
		slog.Info("Vertex AI Gemini service initialized", "project", geminiProjectID, "model", geminiModel, "visionModel", geminiVisionModel, "location", geminiLocation)
	}

	siteCfg := models.DefaultSiteConfig()
	siteCfg.AppName = getEnv("SITE_NAME", siteCfg.AppName)
	siteCfg.Tagline = getEnv("SITE_TAGLINE", siteCfg.Tagline)
	siteCfg.OriginLabel = getEnv("SITE_ORIGIN_LABEL", siteCfg.OriginLabel)
	siteCfg.ContactEmail = getEnv("SITE_CONTACT_EMAIL", siteCfg.ContactEmail)
	siteCfg.DSAREmail = getEnv("SITE_DSAR_EMAIL", siteCfg.ContactEmail)
	if v, err := strconv.ParseFloat(getEnv("SITE_DEFAULT_LAT", ""), 64); err == nil {
		siteCfg.DefaultLat = v
	}
	if v, err := strconv.ParseFloat(getEnv("SITE_DEFAULT_LNG", ""), 64); err == nil {
		siteCfg.DefaultLng = v
	}
	if v, err := strconv.Atoi(getEnv("SITE_DEFAULT_ZOOM", "")); err == nil && v > 0 {
		siteCfg.DefaultZoom = v
	}

	platformAdminEmails := map[string]bool{}
	for _, raw := range strings.Split(os.Getenv("PLATFORM_ADMIN_EMAILS"), ",") {
		if email := strings.ToLower(strings.TrimSpace(raw)); email != "" {
			platformAdminEmails[email] = true
		}
	}

	// Optional idempotent CLI subcommand to seed the 3 regional test clubs (nam, eur, apj)
	if len(os.Args) > 1 && os.Args[1] == "seed-test-orgs" {
		if err := store.SeedTestOrganizations(ctx, dataStore); err != nil {
			slog.Error("Failed to seed test organizations", "error", err)
			os.Exit(1)
		}
		slog.Info("Seeded 3 regional test clubs (nam, eur, apj)")
		return
	}
	if strings.EqualFold(os.Getenv("SEED_TEST_ORGS"), "true") {
		if err := store.SeedTestOrganizations(ctx, dataStore); err != nil {
			slog.Warn("Failed to seed test organizations on startup", "error", err)
		} else {
			slog.Info("Seeded 3 regional test clubs (nam, eur, apj)")
		}
	}

	regionHosts := map[string]string{
		"nam": getEnv("REGION_HOST_NAM", ""),
		"eur": getEnv("REGION_HOST_EUR", ""),
		"apj": getEnv("REGION_HOST_APJ", ""),
	}

	var sessionSigner *handlers.SessionSigner
	if curKey := os.Getenv("SESSION_SECRET"); curKey != "" {
		var prevKey []byte
		if pk := os.Getenv("SESSION_SECRET_PREVIOUS"); pk != "" {
			prevKey = []byte(pk)
		}
		signer, err := handlers.NewSessionSigner([]byte(curKey), prevKey, 24*time.Hour)
		if err != nil {
			slog.Error("Invalid SESSION_SECRET configuration", "error", err)
			os.Exit(1)
		}
		sessionSigner = signer
		slog.Info("Stateless HMAC session cookies enabled", "dualKey", len(prevKey) > 0)
	} else {
		slog.Warn("SESSION_SECRET not set; falling back to Firestore-backed sessions")
	}

	var turnstileVerifier handlers.TurnstileVerifier
	turnstileSiteKey := strings.TrimSpace(os.Getenv("TURNSTILE_SITE_KEY"))
	if secret := strings.TrimSpace(os.Getenv("TURNSTILE_SECRET_KEY")); secret != "" {
		turnstileVerifier = &handlers.CloudflareTurnstileVerifier{Secret: secret}
		slog.Info("Cloudflare Turnstile verification enabled")
	}

	var geoIPResolver *analytics.MaxMindResolver
	if cityDB, asnDB := strings.TrimSpace(os.Getenv("GEOIP_CITY_DB_PATH")), strings.TrimSpace(os.Getenv("GEOIP_ASN_DB_PATH")); cityDB != "" || asnDB != "" {
		res, gErr := analytics.NewMaxMindResolver(cityDB, asnDB)
		if gErr != nil {
			slog.Warn("Offline GeoIP DB unavailable; falling back to proxy geo headers only", "error", gErr)
		} else {
			geoIPResolver = res
			defer func() { _ = geoIPResolver.Close() }()
		}
	}

	var phoneLookup contactcheck.PhoneLookupClient
	var smsVerifier contactcheck.SMSVerifier
	twilioSID := strings.TrimSpace(os.Getenv("TWILIO_ACCOUNT_SID"))
	twilioToken := strings.TrimSpace(os.Getenv("TWILIO_AUTH_TOKEN"))
	twilioVerifySID := strings.TrimSpace(os.Getenv("TWILIO_VERIFY_SERVICE_SID"))
	if twilioSID != "" && twilioToken != "" {
		phoneLookup = &contactcheck.TwilioLookupClient{AccountSID: twilioSID, AuthToken: twilioToken}
		slog.Info("Twilio phone lookup enabled")
		if twilioVerifySID != "" {
			smsVerifier = &contactcheck.TwilioVerifyClient{AccountSID: twilioSID, AuthToken: twilioToken, ServiceSID: twilioVerifySID}
			slog.Info("Twilio Verify adaptive SMS OTP enabled")
		}
	}
	var emailSender contactcheck.EmailSender
	resendKey := strings.TrimSpace(os.Getenv("RESEND_API_KEY"))
	emailFrom := strings.TrimSpace(os.Getenv("EMAIL_FROM"))
	if resendKey != "" && emailFrom != "" {
		emailSender = &contactcheck.ResendEmailSender{APIKey: resendKey, From: emailFrom}
		slog.Info("Reporter email verification enabled via Resend")
	}

	// Initialize handlers with dependencies
	h := &handlers.Handlers{
		Store:               dataStore,
		PlatformStore:       dataStore,
		OrgStore:            dataStore,
		AggregateStore:      dataStore,
		AnalyticsStore:      dataStore,
		GeoIPResolver:       geoIPResolver,
		PhoneLookup:         phoneLookup,
		SMSVerifier:         smsVerifier,
		EmailSender:         emailSender,
		SwarmService:        swarmService,
		LocationService:     locationService,
		GitHubService:       &handlers.RealGitHubService{Client: &http.Client{Timeout: 10 * time.Second}},
		AIService:           aiService,
		SpeciesClassifier:   speciesClassifier,
		SpeciesDailyCap:     handlers.NewDailyAICounter(speciesDailyCap),
		GoogleOAuthConfig:   googleOAuthConfig,
		SessionSigner:       sessionSigner,
		TurnstileVerifier:   turnstileVerifier,
		TurnstileSiteKey:    turnstileSiteKey,
		UploadSigner:        &handlers.GCSSignedPostGenerator{Client: storageClient},
		PlatformAdminEmails: platformAdminEmails,
		RegionHosts:         regionHosts,
		SiteConfig:          siteCfg,
		Version:             version,
		BuildDate:           buildDate,
		Templates:           templates,
		FrontendAssetsURL:   frontendAssetsURL,
		MapboxToken:         mapboxToken,
		BucketName:          bucketName,
		GithubToken:         githubToken,
		GithubRepo:          githubRepo,
	}

	mux := http.NewServeMux()

	// Static file handler
	// This consolidated handler serves static assets from ./static (for production/Docker)
	// or ../frontend/static (for local development), ensuring backend self-sufficiency.
	staticDir := "./static"
	if _, err := os.Stat(staticDir); os.IsNotExist(err) {
		slog.Info("Primary static directory not found, trying fallback", "dir", staticDir)
		staticDir = "../frontend/static"
	}

	if info, err := os.Stat(staticDir); err == nil && info.IsDir() {
		slog.Info("Serving static files", "dir", staticDir, "absPath", func() string {
			abs, _ := filepath.Abs(staticDir)
			return abs
		}())
		fs := http.FileServer(http.Dir(staticDir))
		// Use a more permissive pattern for static files to support all methods (GET, HEAD, etc.)
		mux.Handle("/static/", http.StripPrefix("/static/", fs))
	} else {
		slog.Warn("Static files directory not found or is not a directory, some assets will fail to load", "dir", staticDir)
	}

	// Health and utility routes (/healthz for local Docker checks; /readyz because Cloud Run GFE reserves /healthz)
	healthHandler := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
	mux.HandleFunc("/healthz", healthHandler)
	mux.HandleFunc("/readyz", healthHandler)
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	// Public routes
	// Root handler matches "/" exactly. Go 1.22+ patterns with "GET" also match "HEAD".
	// We use the exact match pattern /{$} to ensure it doesn't act as a catch-all for other paths.
	mux.HandleFunc("GET /{$}", h.IndexHandler)
	mux.HandleFunc("GET /map", h.MapHandler)
	mux.HandleFunc("GET /about", h.AboutHandler)
	mux.HandleFunc("GET /changelog", h.ChangelogHandler)
	mux.HandleFunc("GET /terms", h.TermsHandler)
	mux.HandleFunc("GET /privacy", h.PrivacyHandler)
	mux.HandleFunc("GET /c/{slug}", h.OrgSlugRedirectHandler)
	mux.HandleFunc("GET /c/{slug}/terms", h.OrgTermsHandler)
	mux.HandleFunc("GET /api/organizations", h.ListOrganizationsHandler)
	mux.HandleFunc("GET /api/organizations/{slug}/intake_config", h.OrgIntakeConfigHandler)
	orgApplyLimiter := handlers.NewRateLimitMiddleware(5, time.Minute)
	mux.Handle("POST /api/organizations/apply", orgApplyLimiter(http.HandlerFunc(h.ApplyOrganizationHandler)))
	mux.HandleFunc("GET /api/route_preview", h.RoutePreviewHandler)
	mux.HandleFunc("GET /api/residency/countries", h.ListResidencyCountriesHandler)
	mux.HandleFunc("GET /api/stats/heatmap", h.HeatmapStatsHandler)
	mux.HandleFunc("GET /get_swarms", h.GetSwarmsHandler)
	mux.HandleFunc("GET /login", h.LoginPageHandler)
	mux.HandleFunc("GET /register", h.RegisterPageHandler)
	mux.HandleFunc("GET /auth/google", h.GoogleLoginHandler)
	mux.HandleFunc("GET /auth/google/callback", h.GoogleCallbackHandler)
	authLoginLimiter := handlers.NewRateLimitMiddleware(10, time.Minute)
	authRegisterLimiter := handlers.NewRateLimitMiddleware(5, time.Minute)
	authForgotLimiter := handlers.NewRateLimitMiddleware(5, time.Minute)
	authResetLimiter := handlers.NewRateLimitMiddleware(10, time.Minute)
	swarmSubmitLimiter := handlers.NewRateLimitMiddleware(10, time.Minute)
	mux.Handle("POST /auth/login", authLoginLimiter(http.HandlerFunc(h.UsernameLoginHandler)))
	mux.Handle("POST /auth/register", authRegisterLimiter(http.HandlerFunc(h.UsernameRegisterHandler)))
	mux.HandleFunc("GET /auth/verify-email", h.VerifyEmailHandler)
	mux.HandleFunc("GET /auth/forgot-password", h.ForgotPasswordHandler)
	mux.Handle("POST /auth/forgot-password", authForgotLimiter(http.HandlerFunc(h.ForgotPasswordHandler)))
	mux.HandleFunc("GET /auth/reset-password", h.ResetPasswordHandler)
	mux.Handle("POST /auth/reset-password", authResetLimiter(http.HandlerFunc(h.ResetPasswordHandler)))
	mux.HandleFunc("GET /logout", h.LogoutHandler)
	mux.HandleFunc("GET /auth", h.AuthHandler)
	mux.Handle("POST /prepare_swarm", swarmSubmitLimiter(http.HandlerFunc(h.PrepareSwarmHandler)))
	mux.Handle("POST /confirm_swarm", swarmSubmitLimiter(http.HandlerFunc(h.ConfirmSwarmHandler)))
	mux.HandleFunc("GET /swarm/verify-email", h.VerifySwarmEmailHandler)
	smsVerifyLimiter := handlers.NewRateLimitMiddleware(5, time.Minute)
	mux.Handle("POST /api/verify/sms/send", smsVerifyLimiter(http.HandlerFunc(h.StartSMSVerifyHandler)))
	mux.Handle("POST /api/verify/sms/check", smsVerifyLimiter(http.HandlerFunc(h.CheckSMSVerifyHandler)))
	uploadSignLimiter := handlers.NewRateLimitMiddleware(20, time.Minute)
	mux.Handle("POST /api/uploads/sign", uploadSignLimiter(http.HandlerFunc(h.SignUploadHandler)))
	mediaClassifyLimiter := handlers.NewRateLimitMiddleware(10, time.Minute)
	mux.Handle("POST /api/media/classify", mediaClassifyLimiter(http.HandlerFunc(h.ClassifyMediaHandler)))
	mux.HandleFunc("POST /demo/generate_sample_data", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("site_admin", h.VerifyCSRF(http.HandlerFunc(h.GenerateSampleDataHandler))))).ServeHTTP)
	mux.HandleFunc("POST /api/track_visit", h.TrackVisitHandler)
	trackEventLimiter := handlers.NewRateLimitMiddleware(60, time.Minute)
	mux.Handle("POST /api/track_event", trackEventLimiter(http.HandlerFunc(h.TrackEventHandler)))
	feedbackLimiter := handlers.NewRateLimitMiddleware(10, time.Minute)
	mux.Handle("POST /api/feedback", feedbackLimiter(h.WithSession(h.VerifyCSRF(http.HandlerFunc(h.FeedbackHandler)))))
	mux.Handle("GET /api/visits", h.RequireAuth(h.RequireRole("site_admin", http.HandlerFunc(h.VisitsAPIHandler))))
	mux.Handle("GET /api/analytics", h.RequireAuth(h.RequireAnalyticsAdmin(http.HandlerFunc(h.AnalyticsAPIHandler))))

	// Platform owner console (Google OAuth only, PLATFORM_ADMIN_EMAILS allowlist)
	mux.Handle("GET /platform", h.RequirePlatformAdmin(http.HandlerFunc(h.PlatformConsoleHandler)))
	mux.Handle("POST /platform/config", h.RequirePlatformAdmin(h.VerifyCSRF(http.HandlerFunc(h.PlatformUpdateConfigHandler))))
	mux.Handle("POST /platform/orgs/status", h.RequirePlatformAdmin(h.VerifyCSRF(http.HandlerFunc(h.PlatformUpdateOrgStatusHandler))))

	// Authenticated routes
	mux.Handle("GET /dashboard", h.RequireAuth(http.HandlerFunc(h.DashboardHandler)))
	mux.Handle("GET /swarmlist", h.RequireAuth(http.HandlerFunc(h.SwarmListHandler)))
	mux.Handle("GET /collectorsmap", h.RequireAuth(http.HandlerFunc(h.CollectorsMapHandler)))
	mux.Handle("GET /admin", h.RequireAuth(h.RequireRole("site_admin", http.HandlerFunc(h.AdminHandler))))
	mux.Handle("POST /admin/approve_user", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("collector_admin", h.VerifyCSRF(http.HandlerFunc(h.ApproveUserHandler))))))
	mux.Handle("POST /admin/reject_user", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("collector_admin", h.VerifyCSRF(http.HandlerFunc(h.RejectUserHandler))))))
	mux.Handle("POST /admin/delete_swarm", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("site_admin", h.VerifyCSRF(http.HandlerFunc(h.DeleteSwarmHandler))))))
	mux.Handle("POST /admin/promote_user", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("site_admin", h.VerifyCSRF(http.HandlerFunc(h.PromoteUserHandler))))))
	mux.Handle("GET /collector_admin", h.RequireAuth(h.RequireRole("collector_admin", http.HandlerFunc(h.CollectorAdminHandler))))
	mux.Handle("POST /collector_admin/settings", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("collector_admin", h.VerifyCSRF(http.HandlerFunc(h.UpdateClubSettingsHandler))))))
	mux.Handle("POST /update_swarm_status", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("collector", h.VerifyCSRF(http.HandlerFunc(h.UpdateSwarmStatusHandler))))))
	mux.Handle("POST /assign_swarm", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("collector", h.VerifyCSRF(http.HandlerFunc(h.AssignSwarmHandler))))))
	mux.Handle("POST /claim_swarm", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("collector", h.VerifyCSRF(http.HandlerFunc(h.ClaimSwarmHandler))))))
	mux.Handle("POST /unclaim_swarm", h.RequireAuth(h.VerifyTokenVersion(h.RequireRole("collector", h.VerifyCSRF(http.HandlerFunc(h.UnclaimSwarmHandler))))))
	// Add other routes here as they are refactored

	port := getEnv("PORT", "8080")
	// Validate port to prevent log injection and ensure it's a valid port number
	if _, err := strconv.Atoi(port); err != nil {
		slog.Error("Invalid PORT", "port", strings.ReplaceAll(strings.ReplaceAll(port, "\n", ""), "\r", ""), "error", err) // #nosec G706
		os.Exit(1)
	}
	slog.Info("Starting server", "port", strings.ReplaceAll(strings.ReplaceAll(port, "\n", ""), "\r", ""), "version", strings.ReplaceAll(strings.ReplaceAll(version, "\n", ""), "\r", "")) // #nosec G706

	// Apply security headers to all routes and enforce canonical www host when configured
	handler := handlers.CanonicalHostRedirect(getEnv("CANONICAL_HOST", ""), h.SecurityHeaders(mux))

	srv := &http.Server{
		Addr:         ":" + port,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("Server failed to start", "error", err)
		os.Exit(1)
	}
}
