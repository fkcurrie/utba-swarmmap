// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"
	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/google/uuid"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Storer defines the interface for database and storage operations.
type Storer interface {
	GetAllSwarms(ctx context.Context) ([]models.SwarmReport, error)
	GetSwarmsBySessionID(ctx context.Context, sessionID string) ([]models.SwarmReport, error)
	GetUserByEmail(ctx context.Context, email string) (*models.User, error)
	GetUserByVerificationToken(ctx context.Context, token string) (*models.User, error)
	GetUserByResetToken(ctx context.Context, token string) (*models.User, error)
	CreateUser(ctx context.Context, user models.User) (string, error)
	GetSession(ctx context.Context, sessionID string) (*models.Session, error)
	CreateSession(ctx context.Context, session models.Session) (string, error)
	DeleteSession(ctx context.Context, sessionID string) error
	CreateSwarm(ctx context.Context, swarm models.SwarmReport) error
	UpdateUser(ctx context.Context, userID string, updates []firestore.Update) error
	DeleteUser(ctx context.Context, userID string) error
	UpdateUserFields(ctx context.Context, userID string, fields map[string]interface{}) error
	DeleteSwarm(ctx context.Context, swarmID string) error
	UpdateSwarm(ctx context.Context, swarmID string, updates []firestore.Update) error
	MutateSwarm(ctx context.Context, swarmID string, fn func(current *models.SwarmReport) ([]firestore.Update, error)) error
	GetAllUsers(ctx context.Context) ([]models.User, error)
	TrackVisit(ctx context.Context, visitorID string) error
	GetVisitCounts(ctx context.Context, days int) (map[string]int, error)
	UploadToGCS(ctx context.Context, swarmID string, file io.Reader, filename string) (string, error)
	// Add other methods here as we refactor handlers
}

// Store is the concrete implementation of the Storer interface using Firestore.
type Store struct {
	FirestoreClient FirestoreClient
	StorageClient   StorageClient
	BucketName      string
}

// NewStore creates a new Store.
func NewStore(fs *firestore.Client, sc *storage.Client, bucketName string) *Store {
	var fc FirestoreClient
	if fs != nil {
		fc = &FirestoreClientWrapper{Client: fs}
	}
	var stc StorageClient
	if sc != nil {
		stc = &StorageClientWrapper{Client: sc}
	}
	return &Store{
		FirestoreClient: fc,
		StorageClient:   stc,
		BucketName:      bucketName,
	}
}

const (
	reportsCollection  = "swarms"
	usersCollection    = "users"
	sessionsCollection = "sessions"
	visitsCollection   = "visits"
	visitShardCount    = 10
)

func visitShardID(day, visitorID string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(visitorID))
	shard := h.Sum32() % visitShardCount
	return fmt.Sprintf("%s_shard_%d", day, shard)
}

// TrackVisit increments one of 10 sharded daily counters without transactions or UUID arrays,
// avoiding Firestore's 1 write/sec single-document limit and 1 MiB document ceiling.
func (s *Store) TrackVisit(ctx context.Context, visitorID string) error {
	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	docRef := s.FirestoreClient.Collection(visitsCollection).Doc(visitShardID(today, visitorID))

	_, err := docRef.Set(ctx, map[string]interface{}{
		"day":       today,
		"count":     firestore.Increment(1),
		"timestamp": now,
	}, firestore.MergeAll)
	return err
}

// GetVisitCounts retrieves visit totals for the last n days, summing sharded counter docs
// while remaining backwards-compatible with legacy unsharded visitors-array documents.
func (s *Store) GetVisitCounts(ctx context.Context, days int) (map[string]int, error) {
	slog.Info("GetVisitCounts called", "days", days) // #nosec G706
	visitCounts := make(map[string]int)
	now := time.Now().UTC()
	startDate := now.AddDate(0, 0, -days)
	slog.Info("Querying visits", "startDate", startDate) // #nosec G706

	iter := s.FirestoreClient.Collection(visitsCollection).Where("timestamp", ">=", startDate).Documents(ctx)
	defer iter.Stop()

	docCount := 0
	for {
		doc, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			slog.Error("Error iterating visits", "error", err) // #nosec G706
			return nil, fmt.Errorf("failed to iterate visits: %v", err)
		}
		docCount++
		data := doc.Data()
		dateStr, _ := data["day"].(string)
		if dateStr == "" {
			timestamp, ok := data["timestamp"].(time.Time)
			if !ok {
				slog.Warn("Skipping visit document with invalid timestamp", "docID", strings.ReplaceAll(strings.ReplaceAll(doc.ID(), "\n", ""), "\r", "")) // #nosec G706
				continue
			}
			dateStr = timestamp.UTC().Format("2006-01-02")
		}
		if count, ok := data["count"].(int64); ok {
			visitCounts[dateStr] += int(count)
		} else if countInt, ok := data["count"].(int); ok {
			visitCounts[dateStr] += countInt
		} else if visitors, ok := data["visitors"].([]interface{}); ok {
			visitCounts[dateStr] += len(visitors)
		}
	}
	slog.Info("Found visit documents", "count", docCount) // #nosec G706

	// Ensure all days in the range are present in the map
	for i := 0; i < days; i++ {
		date := now.AddDate(0, 0, -i).Format("2006-01-02")
		if _, ok := visitCounts[date]; !ok {
			visitCounts[date] = 0
		}
	}

	slog.Info("Returning visit counts", "count", len(visitCounts)) // #nosec G706
	return visitCounts, nil
}

// GetUserByEmail finds a user by their email address.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (*models.User, error) {
	iter := s.FirestoreClient.Collection(usersCollection).Where("email", "==", email).Documents(ctx)
	doc, err := iter.Next()
	if err == iterator.Done {
		return nil, nil // User not found
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query user: %w", err)
	}

	var user models.User
	if err := doc.DataTo(&user); err != nil {
		return nil, fmt.Errorf("failed to decode user: %w", err)
	}
	user.ID = doc.ID()
	return &user, nil
}

// GetUserByVerificationToken finds a user by their verification token.
func (s *Store) GetUserByVerificationToken(ctx context.Context, token string) (*models.User, error) {
	iter := s.FirestoreClient.Collection(usersCollection).Where("verification_token", "==", token).Documents(ctx)
	doc, err := iter.Next()
	if err == iterator.Done {
		return nil, nil // User not found
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query user by verification token: %w", err)
	}

	var user models.User
	if err := doc.DataTo(&user); err != nil {
		return nil, fmt.Errorf("failed to decode user: %w", err)
	}
	user.ID = doc.ID()
	return &user, nil
}

// GetUserByResetToken finds a user by their reset token.
func (s *Store) GetUserByResetToken(ctx context.Context, token string) (*models.User, error) {
	iter := s.FirestoreClient.Collection(usersCollection).Where("reset_token", "==", token).Documents(ctx)
	doc, err := iter.Next()
	if err == iterator.Done {
		return nil, nil // User not found
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query user by reset token: %w", err)
	}

	var user models.User
	if err := doc.DataTo(&user); err != nil {
		return nil, fmt.Errorf("failed to decode user: %w", err)
	}
	user.ID = doc.ID()
	return &user, nil
}

// CreateUser creates a new user in Firestore.
func (s *Store) CreateUser(ctx context.Context, user models.User) (string, error) {
	userID := uuid.New().String()
	_, err := s.FirestoreClient.Collection(usersCollection).Doc(userID).Set(ctx, user)
	if err != nil {
		return "", fmt.Errorf("failed to create user: %w", err)
	}
	return userID, nil
}

// GetSession retrieves a session from Firestore.
func (s *Store) GetSession(ctx context.Context, sessionID string) (*models.Session, error) {
	doc, err := s.FirestoreClient.Collection(sessionsCollection).Doc(sessionID).Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("session not found in Firestore: %w", err)
	}

	var session models.Session
	if err := doc.DataTo(&session); err != nil {
		return nil, fmt.Errorf("failed to decode session: %w", err)
	}
	return &session, nil
}

// CreateSession creates a new session in Firestore.
func (s *Store) CreateSession(ctx context.Context, session models.Session) (string, error) {
	sessionID := uuid.New().String()
	if session.CSRFToken == "" {
		session.CSRFToken = uuid.New().String()
	}
	_, err := s.FirestoreClient.Collection(sessionsCollection).Doc(sessionID).Set(ctx, session)
	if err != nil {
		return "", fmt.Errorf("failed to create session: %w", err)
	}
	return sessionID, nil
}

// DeleteSession removes a session from Firestore.
func (s *Store) DeleteSession(ctx context.Context, sessionID string) error {
	_, err := s.FirestoreClient.Collection(sessionsCollection).Doc(sessionID).Delete(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete session from Firestore: %w", err)
	}
	return nil
}

// ErrAlreadyExists is returned when creating a document whose ID already exists.
var ErrAlreadyExists = errors.New("document already exists")

// CreateSwarm creates a new swarm report in Firestore without overwriting existing reports.
func (s *Store) CreateSwarm(ctx context.Context, swarm models.SwarmReport) error {
	_, err := s.FirestoreClient.Collection(reportsCollection).Doc(swarm.ID).Create(ctx, swarm)
	if err != nil {
		if status.Code(err) == codes.AlreadyExists {
			return fmt.Errorf("failed to create swarm: %w", ErrAlreadyExists)
		}
		return fmt.Errorf("failed to create swarm: %w", err)
	}
	return nil
}

// UpdateUser updates a user in Firestore.
func (s *Store) UpdateUser(ctx context.Context, userID string, updates []firestore.Update) error {
	_, err := s.FirestoreClient.Collection(usersCollection).Doc(userID).Update(ctx, updates)
	if err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}
	return nil
}

// UpdateUserFields updates specific fields of a user in Firestore.
func (s *Store) UpdateUserFields(ctx context.Context, userID string, fields map[string]interface{}) error {
	var updates []firestore.Update
	for k, v := range fields {
		updates = append(updates, firestore.Update{
			Path:  k,
			Value: v,
		})
	}
	_, err := s.FirestoreClient.Collection(usersCollection).Doc(userID).Update(ctx, updates)
	if err != nil {
		return fmt.Errorf("failed to update user fields: %w", err)
	}
	return nil
}

// DeleteUser deletes a user from Firestore.
func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	_, err := s.FirestoreClient.Collection(usersCollection).Doc(userID).Delete(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete user from Firestore: %w", err)
	}
	return nil
}

// DeleteSwarm deletes a swarm report from Firestore.
func (s *Store) DeleteSwarm(ctx context.Context, swarmID string) error {
	_, err := s.FirestoreClient.Collection(reportsCollection).Doc(swarmID).Delete(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete swarm: %w", err)
	}
	return nil
}

// DeleteMedia removes a media object belonging to this store's bucket (best-effort).
func (s *Store) DeleteMedia(ctx context.Context, rawURL string) error {
	if s.StorageClient == nil || s.BucketName == "" {
		return nil
	}
	objectKey := extractBucketObjectKey(rawURL, s.BucketName)
	if objectKey == "" {
		return nil
	}
	obj := s.StorageClient.Bucket(s.BucketName).Object(objectKey)
	deleter, ok := obj.(interface{ Delete(context.Context) error })
	if !ok {
		return nil
	}
	err := deleter.Delete(ctx)
	if err != nil && !errors.Is(err, storage.ErrObjectNotExist) {
		return fmt.Errorf("failed to delete media object %s: %w", objectKey, err)
	}
	return nil
}

func extractBucketObjectKey(rawURL, bucketName string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || bucketName == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "gs://"+bucketName+"/") {
		return strings.TrimPrefix(trimmed, "gs://"+bucketName+"/")
	}
	if u, err := url.Parse(trimmed); err == nil && u.Path != "" {
		host := strings.ToLower(u.Host)
		if host == "storage.googleapis.com" || host == "storage.cloud.google.com" || strings.HasPrefix(host, "localhost:") || strings.HasPrefix(host, "127.0.0.1:") {
			prefix := "/" + bucketName + "/"
			if idx := strings.Index(u.Path, prefix); idx >= 0 {
				return strings.TrimPrefix(u.Path[idx:], prefix)
			}
		}
	}
	return ""
}

// UploadClubTermsPDF validates a PDF header and uploads a club's optional local terms/waiver document.
func (s *Store) UploadClubTermsPDF(ctx context.Context, slug string, file io.Reader) (string, error) {
	if s.StorageClient == nil || s.BucketName == "" {
		return "", fmt.Errorf("object storage is not configured")
	}
	header := make([]byte, 5)
	n, err := io.ReadFull(file, header)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", fmt.Errorf("failed to inspect PDF header: %w", err)
	}
	if n < 4 || string(header[:4]) != "%PDF" {
		return "", fmt.Errorf("uploaded file is not a valid PDF document")
	}
	uniqueKey := fmt.Sprintf("club-terms/%s/%s.pdf", slug, uuid.New().String())
	obj := s.StorageClient.Bucket(s.BucketName).Object(uniqueKey)
	writer := obj.NewWriter(ctx)
	writer.SetContentType("application/pdf")
	if _, err := io.Copy(writer, io.MultiReader(bytes.NewReader(header[:n]), file)); err != nil {
		return "", fmt.Errorf("failed to copy PDF data: %w", err)
	}
	if err := writer.Close(); err != nil {
		return "", fmt.Errorf("failed to close PDF writer: %w", err)
	}
	return fmt.Sprintf("https://storage.googleapis.com/%s/%s", s.BucketName, uniqueKey), nil
}

// ErrNotFound is returned when a requested Firestore document does not exist.
var ErrNotFound = errors.New("document not found")

// UpdateSwarm updates a swarm report in Firestore.
func (s *Store) UpdateSwarm(ctx context.Context, swarmID string, updates []firestore.Update) error {
	_, err := s.FirestoreClient.Collection(reportsCollection).Doc(swarmID).Update(ctx, updates)
	if err != nil {
		return fmt.Errorf("failed to update swarm: %w", err)
	}
	return nil
}

// MutateSwarm atomically reads a swarm document inside a Firestore transaction,
// passes it to fn to validate and compute updates, and writes the updates.
func (s *Store) MutateSwarm(ctx context.Context, swarmID string, fn func(current *models.SwarmReport) ([]firestore.Update, error)) error {
	docRef := s.FirestoreClient.Collection(reportsCollection).Doc(swarmID)
	return s.FirestoreClient.RunTransaction(ctx, func(_ context.Context, tx Transaction) error {
		snap, err := tx.Get(docRef)
		if err != nil {
			if status.Code(err) == codes.NotFound {
				return ErrNotFound
			}
			return fmt.Errorf("failed to fetch swarm: %w", err)
		}
		if snap == nil || !snap.Exists() {
			return ErrNotFound
		}
		var current models.SwarmReport
		if err := snap.DataTo(&current); err != nil {
			return fmt.Errorf("failed to decode swarm: %w", err)
		}
		current.ID = snap.ID()

		updates, err := fn(&current)
		if err != nil {
			return err
		}
		if len(updates) == 0 {
			return nil
		}
		return tx.Update(docRef, updates)
	})
}

// GetAllUsers retrieves all users from Firestore.
func (s *Store) GetAllUsers(ctx context.Context) ([]models.User, error) {
	users := []models.User{}
	iter := s.FirestoreClient.Collection(usersCollection).Documents(ctx)
	for {
		doc, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to iterate firestore documents: %w", err)
		}

		var user models.User
		if err := doc.DataTo(&user); err != nil {
			slog.Error("failed to convert firestore document to User", "error", err, "docID", strings.ReplaceAll(strings.ReplaceAll(doc.ID(), "\n", ""), "\r", "")) // #nosec G706
			continue
		}
		user.ID = doc.ID()
		users = append(users, user)
	}
	return users, nil
}

// GetAllSwarms retrieves all swarm reports from Firestore.
func (s *Store) GetAllSwarms(ctx context.Context) ([]models.SwarmReport, error) {
	reports := []models.SwarmReport{}
	iter := s.FirestoreClient.Collection(reportsCollection).Documents(ctx)
	for {
		doc, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to iterate firestore documents: %w", err)
		}

		var report models.SwarmReport
		if err := doc.DataTo(&report); err != nil {
			slog.Error("failed to convert firestore document to SwarmReport", "error", err, "docID", strings.ReplaceAll(strings.ReplaceAll(doc.ID(), "\n", ""), "\r", "")) // #nosec G706
			continue
		}
		report.ID = doc.ID()
		reports = append(reports, report)
	}
	return reports, nil
}

// GetSwarmsBySessionID retrieves swarm reports for a specific session ID.
func (s *Store) GetSwarmsBySessionID(ctx context.Context, sessionID string) ([]models.SwarmReport, error) {
	reports := []models.SwarmReport{}
	iter := s.FirestoreClient.Collection(reportsCollection).Where("reporterSessionID", "==", sessionID).Documents(ctx)
	for {
		doc, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to iterate firestore documents: %w", err)
		}

		var report models.SwarmReport
		if err := doc.DataTo(&report); err != nil {
			slog.Error("failed to convert firestore document to SwarmReport", "error", err, "docID", strings.ReplaceAll(strings.ReplaceAll(doc.ID(), "\n", ""), "\r", "")) // #nosec G706
			continue
		}
		report.ID = doc.ID()
		reports = append(reports, report)
	}
	return reports, nil
}

// UploadToGCS uploads a validated media file to Google Cloud Storage.
func (s *Store) UploadToGCS(ctx context.Context, swarmID string, file io.Reader, filename string) (string, error) {
	header := make([]byte, 512)
	n, err := io.ReadFull(file, header)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", fmt.Errorf("failed to inspect file header: %w", err)
	}
	contentType, ext, err := ValidateMediaHeader(filename, header[:n])
	if err != nil {
		return "", err
	}

	uniqueFilename := fmt.Sprintf("%s/%s%s", swarmID, uuid.New().String(), ext)
	slog.Info("Uploading file to GCS", "filename", strings.ReplaceAll(strings.ReplaceAll(filename, "\n", ""), "\r", ""), "uniqueFilename", strings.ReplaceAll(strings.ReplaceAll(uniqueFilename, "\n", ""), "\r", "")) // #nosec G706

	obj := s.StorageClient.Bucket(s.BucketName).Object(uniqueFilename)
	writer := obj.NewWriter(ctx)
	writer.SetContentType(contentType)
	// Do not call SetACL: regional buckets use Uniform Bucket-Level Access (UBLA)
	// and serve private objects via short-lived V4 Signed GET URLs.

	reader := io.MultiReader(bytes.NewReader(header[:n]), file)
	if _, err := io.Copy(writer, reader); err != nil {
		return "", fmt.Errorf("failed to copy file data: %w", err)
	}
	if err := writer.Close(); err != nil {
		return "", fmt.Errorf("failed to close writer: %w", err)
	}

	url := fmt.Sprintf("https://storage.googleapis.com/%s/%s", s.BucketName, uniqueFilename)
	slog.Info("Successfully uploaded to GCS", "filename", strings.ReplaceAll(strings.ReplaceAll(filename, "\n", ""), "\r", ""), "url", strings.ReplaceAll(strings.ReplaceAll(url, "\n", ""), "\r", "")) // #nosec G706
	return url, nil
}
