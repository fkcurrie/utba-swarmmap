// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

document.addEventListener('DOMContentLoaded', function () {
  const mapElement = document.getElementById('map');
  const reportSwarmBtn = document.getElementById('reportSwarmBtn');
  const reportSwarmForm = document.getElementById('reportSwarmForm');
  const galleryInput = document.getElementById('gallery-input');
  const cameraInput = document.getElementById('camera-input');
  const videoInput = document.getElementById('video-input');
  const selectedFilesList = document.getElementById('selectedFilesList');
  const fileManagementArea = document.getElementById('fileManagementArea');
  const totalFileCount = document.getElementById('totalFileCount');
  const clearAllFilesBtn = document.getElementById('clearAllFilesBtn');

  let map;
  let selectedFiles = [];
  let userMarker;

  // Caching configuration
  const CACHE_KEY_BASE = 'utba_swarms_cache';
  const CACHE_TTL = 5 * 60 * 1000; // 5 minutes

  if (mapElement) {
    const mapLib =
      typeof maplibregl !== 'undefined'
        ? maplibregl
        : typeof mapboxgl !== 'undefined'
          ? mapboxgl
          : null;
    if (!mapLib) {
      console.warn(
        'MapLibre GL JS is not loaded. Check script include in footer.html.',
      );
      mapElement.innerHTML =
        '<div class="alert alert-danger m-3">Map library failed to load. You can still submit a swarm report using the button above.</div>';
    } else {
      const styleURL =
        window.MAP_STYLE_URL || 'https://tiles.openfreemap.org/styles/liberty';

      try {
        const isNarrowViewport = window.innerWidth < 640;
        map = new mapLib.Map({
          container: 'map',
          style: styleURL,
          center: [0, 20],
          zoom: isNarrowViewport ? 0.9 : 1.4,
          cooperativeGestures: true,
        });
      } catch (e) {
        console.warn('Failed to initialize map:', e);
        map = null;
        mapElement.classList.remove('maplibregl-map', 'mapboxgl-map');
        mapElement.innerHTML = '';
        const errDiv = document.createElement('div');
        errDiv.className = 'alert alert-warning m-3';
        errDiv.setAttribute('role', 'status');
        errDiv.textContent =
          'Interactive map is unavailable in this browser. You can still submit a swarm report using the button above.';
        mapElement.appendChild(errDiv);
      }
    }

    if (map) {
      map.addControl(new mapLib.NavigationControl());

      map.on('load', () => {
        // Initialize sources and layers
        map.addSource('swarms', {
          type: 'geojson',
          data: { type: 'FeatureCollection', features: [] },
          cluster: true,
          clusterMaxZoom: 14,
          clusterRadius: 50,
        });

        // Cluster layers
        map.addLayer({
          id: 'clusters',
          type: 'circle',
          source: 'swarms',
          filter: ['has', 'point_count'],
          paint: {
            'circle-color': [
              'step',
              ['get', 'point_count'],
              '#51bbd6',
              10,
              '#f1f075',
              30,
              '#f28cb1',
            ],
            'circle-radius': [
              'step',
              ['get', 'point_count'],
              20,
              10,
              30,
              30,
              40,
            ],
            'circle-stroke-width': 2,
            'circle-stroke-color': '#fff',
          },
        });

        map.addLayer({
          id: 'cluster-count',
          type: 'symbol',
          source: 'swarms',
          filter: ['has', 'point_count'],
          layout: {
            'text-field': '{point_count_abbreviated}',
            'text-font': ['Noto Sans Bold'],
            'text-size': 12,
          },
        });

        // Unclustered points
        map.addLayer({
          id: 'unclustered-point',
          type: 'circle',
          source: 'swarms',
          filter: ['!', ['has', 'point_count']],
          paint: {
            'circle-color': [
              'match',
              ['get', 'displayStatus'],
              'Verified',
              '#fbc531',
              'Claimed',
              '#ff8c00',
              'Captured',
              '#4cd137',
              'Archived',
              '#487eb0',
              '#e84118', // Default Red-Orange for Reported
            ],
            'circle-radius': 10,
            'circle-stroke-width': 2,
            'circle-stroke-color': '#fff',
          },
        });

        // Click on cluster to zoom in
        map.on('click', 'clusters', (e) => {
          const features = map.queryRenderedFeatures(e.point, {
            layers: ['clusters'],
          });
          const clusterId = features[0].properties.cluster_id;
          map
            .getSource('swarms')
            .getClusterExpansionZoom(clusterId, (err, zoom) => {
              if (err) return;
              map.easeTo({
                center: features[0].geometry.coordinates,
                zoom: zoom,
              });
            });
        });

        // Click on unclustered point to show popup
        map.on('click', 'unclustered-point', (e) => {
          const coordinates = e.features[0].geometry.coordinates.slice();
          const swarm = e.features[0].properties;

          // Ensure that if the map is zoomed out such that multiple
          // copies of the feature are visible, the popup appears
          // over the copy being pointed to.
          while (Math.abs(e.lngLat.lng - coordinates[0]) > 180) {
            coordinates[0] += e.lngLat.lng > coordinates[0] ? 360 : -360;
          }

          // Helper to parse potential stringified JSON from Mapbox properties
          const parseProp = globalThis.SwarmMapHelpers.parseProp;

          const isSafeMediaURL = (raw) =>
            globalThis.SwarmMapHelpers.isSafeMediaURL(
              raw,
              window.location.hostname,
            );

          const allMedia = [
            ...parseProp(swarm.reportedMediaURLs),
            ...parseProp(swarm.capturedMediaURLs),
            ...parseProp(swarm.mediaURLs),
          ].filter(isSafeMediaURL);

          const popupContent = document.createElement('div');
          popupContent.className = 'swarm-popup';

          const statusHeading = document.createElement('h6');
          statusHeading.className = 'mb-1';
          const statusStrong = document.createElement('strong');
          statusStrong.textContent = swarm.displayStatus || '';
          statusHeading.appendChild(statusStrong);
          popupContent.appendChild(statusHeading);

          const locP = document.createElement('p');
          locP.className = 'mb-1 text-muted small';
          const locIcon = document.createElement('i');
          locIcon.className = 'fa-solid fa-location-dot me-1';
          locP.appendChild(locIcon);
          locP.appendChild(
            document.createTextNode(` ${swarm.nearestIntersection || ''}`),
          );
          popupContent.appendChild(locP);

          const timeP = document.createElement('p');
          timeP.className = 'mb-2 small';
          const timeIcon = document.createElement('i');
          timeIcon.className = 'fa-regular fa-clock me-1';
          timeP.appendChild(timeIcon);
          timeP.appendChild(
            document.createTextNode(
              ` ${new Date(swarm.reportedTimestamp).toLocaleString()}`,
            ),
          );
          popupContent.appendChild(timeP);

          const descDiv = document.createElement('div');
          descDiv.className = 'p-2 bg-light rounded small mb-2';
          descDiv.textContent = swarm.description || '';
          popupContent.appendChild(descDiv);

          if (allMedia.length > 0) {
            const mediaWrap = document.createElement('div');
            mediaWrap.className = 'd-grid';
            const mediaBtn = document.createElement('button');
            mediaBtn.type = 'button';
            mediaBtn.className = 'btn btn-sm btn-primary view-media-btn';
            mediaBtn.dataset.mediaUrls = JSON.stringify(allMedia);
            const mediaIcon = document.createElement('i');
            mediaIcon.className = 'fa-solid fa-images me-1';
            mediaBtn.appendChild(mediaIcon);
            mediaBtn.appendChild(
              document.createTextNode(` View ${allMedia.length} Photo/Video`),
            );
            mediaWrap.appendChild(mediaBtn);
            popupContent.appendChild(mediaWrap);
          }

          if (
            swarm.reporterName ||
            swarm.reporterPhone ||
            swarm.reporterEmail
          ) {
            const hr = document.createElement('hr');
            hr.className = 'my-2';
            popupContent.appendChild(hr);
            const contactSmall = document.createElement('small');
            const contactTitle = document.createElement('strong');
            contactTitle.textContent = 'Reporter Contact:';
            contactSmall.appendChild(contactTitle);
            contactSmall.appendChild(document.createElement('br'));
            if (swarm.reporterName) {
              contactSmall.appendChild(
                document.createTextNode(`Name: ${swarm.reporterName}`),
              );
              contactSmall.appendChild(document.createElement('br'));
            }
            if (swarm.reporterPhone) {
              contactSmall.appendChild(
                document.createTextNode(`Phone: ${swarm.reporterPhone}`),
              );
              contactSmall.appendChild(document.createElement('br'));
            }
            if (swarm.reporterEmail) {
              contactSmall.appendChild(
                document.createTextNode(`Email: ${swarm.reporterEmail}`),
              );
              contactSmall.appendChild(document.createElement('br'));
            }
            popupContent.appendChild(contactSmall);
          }
          if (
            window.USER_ROLE &&
            ['collector', 'collector_admin', 'site_admin'].includes(
              window.USER_ROLE,
            ) &&
            ['Reported', 'Verified'].includes(swarm.status) &&
            !swarm.assignedCollectorID
          ) {
            const claimWrap = document.createElement('div');
            claimWrap.className = 'd-grid mt-2 pt-2 border-top';
            const claimForm = document.createElement('form');
            claimForm.action = '/claim_swarm';
            claimForm.method = 'POST';

            const swarmInput = document.createElement('input');
            swarmInput.type = 'hidden';
            swarmInput.name = 'swarmID';
            swarmInput.value = swarm.id || '';
            claimForm.appendChild(swarmInput);

            const csrfInput = document.createElement('input');
            csrfInput.type = 'hidden';
            csrfInput.name = 'csrf_token';
            csrfInput.value = window.CSRF_TOKEN || '';
            claimForm.appendChild(csrfInput);

            const claimBtn = document.createElement('button');
            claimBtn.type = 'submit';
            claimBtn.className = 'btn btn-sm btn-success w-100';
            const claimIcon = document.createElement('i');
            claimIcon.className = 'fa-solid fa-hand-holding-heart me-1';
            claimBtn.appendChild(claimIcon);
            claimBtn.appendChild(document.createTextNode(' Claim Swarm'));
            claimForm.appendChild(claimBtn);

            claimWrap.appendChild(claimForm);
            popupContent.appendChild(claimWrap);
          }

          new mapLib.Popup()
            .setLngLat(coordinates)
            .setDOMContent(popupContent)
            .addTo(map);
        });

        map.on('mouseenter', 'clusters', () => {
          map.getCanvas().style.cursor = 'pointer';
        });
        map.on('mouseleave', 'clusters', () => {
          map.getCanvas().style.cursor = '';
        });
        map.on('mouseenter', 'unclustered-point', () => {
          map.getCanvas().style.cursor = 'pointer';
        });
        map.on('mouseleave', 'unclustered-point', () => {
          map.getCanvas().style.cursor = '';
        });

        // Established clubs/associations source and pin layer (non-PII verified registry)
        map.addSource('clubs', {
          type: 'geojson',
          data: { type: 'FeatureCollection', features: [] },
        });

        map.addLayer({
          id: 'club-pins',
          type: 'circle',
          source: 'clubs',
          paint: {
            'circle-color': '#0f5132',
            'circle-radius': 8,
            'circle-stroke-width': 2.5,
            'circle-stroke-color': '#fbc531',
          },
        });

        map.on('click', 'club-pins', (e) => {
          const coordinates = e.features[0].geometry.coordinates.slice();
          const club = e.features[0].properties || {};
          while (Math.abs(e.lngLat.lng - coordinates[0]) > 180) {
            coordinates[0] += e.lngLat.lng > coordinates[0] ? 360 : -360;
          }
          const popupContent = document.createElement('div');
          popupContent.className = 'p-1';
          const title = document.createElement('strong');
          title.textContent = club.name || 'Beekeeping club';
          popupContent.appendChild(title);

          const metaParts = [];
          if (club.preferredCountry) {
            metaParts.push(String(club.preferredCountry).toUpperCase());
          } else if (club.dataRegion) {
            metaParts.push(String(club.dataRegion).toUpperCase());
          }
          if (club.radiusKm) {
            metaParts.push(`${club.radiusKm} km area`);
          }
          if (metaParts.length > 0) {
            const meta = document.createElement('div');
            meta.className = 'small text-muted mt-1';
            meta.textContent = metaParts.join(' · ');
            popupContent.appendChild(meta);
          }

          const badge = document.createElement('div');
          badge.className = 'small fw-bold text-success mt-1';
          badge.textContent = club.orgType || 'Club';
          popupContent.appendChild(badge);

          new mapLib.Popup()
            .setLngLat(coordinates)
            .setDOMContent(popupContent)
            .addTo(map);
        });

        map.on('mouseenter', 'club-pins', () => {
          map.getCanvas().style.cursor = 'pointer';
        });
        map.on('mouseleave', 'club-pins', () => {
          map.getCanvas().style.cursor = '';
        });

        fetchSwarms();
        fetchClubs();
      });

      // Map click for reporting
      map.on('click', async (e) => {
        // Don't trigger if clicking on a cluster, swarm point, or club pin
        const features = map.queryRenderedFeatures(e.point, {
          layers: ['clusters', 'unclustered-point', 'club-pins'],
        });
        if (features.length > 0) return;

        const { lng, lat } = e.lngLat;
        const latInput = document.getElementById('latitude');
        const lngInput = document.getElementById('longitude');
        if (latInput) latInput.value = lat;
        if (lngInput) lngInput.value = lng;

        const intersectionInput = document.getElementById('intersection');
        if (intersectionInput) {
          const originalPlaceholder = intersectionInput.placeholder;
          intersectionInput.value = '';
          intersectionInput.placeholder = 'Fetching nearest intersection...';

          const intersection = await getNearestIntersection(lat, lng);
          intersectionInput.value = intersection;
          intersectionInput.placeholder = originalPlaceholder;
        }

        const reportModalEl = document.getElementById('reportSwarmModal');
        if (reportModalEl && typeof bootstrap !== 'undefined') {
          try {
            const reportModal =
              bootstrap.Modal.getOrCreateInstance(reportModalEl);
            reportModal.show();
          } catch (e) {
            console.warn('Failed to show report modal on map click:', e);
          }
        }
      });
    }
  }

  // Render swarms on map and list
  const renderSwarms = (swarms) => {
    const debugSwarms = document.getElementById('debugSwarms');

    if (debugSwarms) debugSwarms.innerHTML = '';

    if (!Array.isArray(swarms)) {
      console.warn('Swarms data is not an array:', swarms);
      return;
    }

    // Update Mapbox source
    if (map && map.getSource('swarms')) {
      const geojson = {
        type: 'FeatureCollection',
        features: swarms.map((swarm) => ({
          type: 'Feature',
          geometry: {
            type: 'Point',
            coordinates: [swarm.longitude, swarm.latitude],
          },
          properties: {
            ...swarm,
            // Convert arrays to strings for Mapbox properties to avoid issues
            reportedMediaURLs: JSON.stringify(swarm.reportedMediaURLs || []),
            capturedMediaURLs: JSON.stringify(swarm.capturedMediaURLs || []),
            mediaURLs: JSON.stringify(swarm.mediaURLs || []),
          },
        })),
      };
      map.getSource('swarms').setData(geojson);
    }

    if (swarms.length === 0) {
      if (debugSwarms) {
        debugSwarms.innerHTML =
          '<div class="text-center p-3 text-muted">No swarms reported yet.</div>';
      }
      return;
    }

    if (debugSwarms) {
      swarms.forEach((swarm) => {
        const swarmDiv = document.createElement('div');
        swarmDiv.className = 'border-bottom mb-1 pb-1 hover-bg-light';
        swarmDiv.style.cursor = 'pointer';
        const headerDiv = document.createElement('div');
        headerDiv.className = 'd-flex justify-content-between';
        const statusStrong = document.createElement('strong');
        statusStrong.textContent = swarm.displayStatus || '';
        const timeSmall = document.createElement('small');
        timeSmall.className = 'text-muted';
        timeSmall.textContent = new Date(
          swarm.reportedTimestamp,
        ).toLocaleTimeString();
        headerDiv.appendChild(statusStrong);
        headerDiv.appendChild(timeSmall);

        const locDiv = document.createElement('div');
        locDiv.className = 'text-truncate small';
        locDiv.textContent = swarm.nearestIntersection || '';

        swarmDiv.appendChild(headerDiv);
        swarmDiv.appendChild(locDiv);
        swarmDiv.onclick = () => {
          if (map) {
            map.flyTo({
              center: [swarm.longitude, swarm.latitude],
              zoom: 16,
            });
          }
        };
        debugSwarms.appendChild(swarmDiv);
      });
    }
  };

  // Fetch and display swarms with caching
  const fetchSwarms = async (forceRefresh = false) => {
    const debugSwarms = document.getElementById('debugSwarms');
    const cacheKey = debugSwarms
      ? `${CACHE_KEY_BASE}_collector`
      : CACHE_KEY_BASE;

    if (!forceRefresh) {
      const cached = sessionStorage.getItem(cacheKey);
      if (cached) {
        try {
          const { timestamp, data } = JSON.parse(cached);
          if (Date.now() - timestamp < CACHE_TTL) {
            console.log('Using cached swarm data');
            renderSwarms(data);
            return;
          }
        } catch (e) {
          console.warn('Cache parse error', e);
        }
      }
    }

    try {
      if (debugSwarms) {
        debugSwarms.innerHTML =
          '<div class="text-center p-2"><div class="spinner-border spinner-border-sm text-primary" role="status"></div> Loading...</div>';
      }

      const visitorId = localStorage.getItem('utba_visitor_id');
      const hasValidVisitorId = visitorId && visitorId !== 'null';
      const url =
        hasValidVisitorId && !debugSwarms
          ? `/get_swarms?sessionId=${encodeURIComponent(visitorId)}`
          : '/get_swarms';
      const response = await fetch(url);
      if (!response.ok) throw new Error('Failed to fetch swarms');
      const swarms = await response.json();

      sessionStorage.setItem(
        cacheKey,
        JSON.stringify({
          timestamp: Date.now(),
          data: swarms,
        }),
      );

      renderSwarms(swarms);
    } catch (error) {
      console.warn('Error fetching swarms:', error);
      if (debugSwarms)
        debugSwarms.innerHTML =
          '<div class="alert alert-danger p-2 small">Error loading swarms.</div>';
    }
  };

  // Fetch and plot verified, non-test beekeeping clubs/associations
  const fetchClubs = async () => {
    if (!map || !map.getSource('clubs')) return;
    try {
      const response = await fetch('/api/organizations');
      if (!response.ok) return;
      const orgs = await response.json();
      if (!Array.isArray(orgs)) return;
      const features = globalThis.SwarmMapHelpers.buildClubFeatures(orgs);
      map.getSource('clubs').setData({
        type: 'FeatureCollection',
        features,
      });
    } catch (err) {
      console.warn('Could not load clubs for map:', err);
    }
  };

  // Hook up map controls
  const btnRefresh = document.getElementById('btnRefresh');
  if (btnRefresh) {
    btnRefresh.addEventListener('click', () => {
      fetchSwarms(true);
      fetchClubs();
    });
  }

  const btnRecentre = document.getElementById('btnRecentre');
  if (btnRecentre) {
    btnRecentre.addEventListener('click', () => {
      if (navigator.geolocation) {
        const originalContent = btnRecentre.innerHTML;
        btnRecentre.disabled = true;
        btnRecentre.innerHTML =
          '<i class="fa-solid fa-spinner fa-spin me-1"></i> Recentring...';

        navigator.geolocation.getCurrentPosition(
          (position) => {
            const { latitude, longitude } = position.coords;
            if (map) {
              map.flyTo({ center: [longitude, latitude], zoom: 15 });
              if (userMarker) userMarker.remove();
              const mapLibLocal =
                typeof maplibregl !== 'undefined' ? maplibregl : mapboxgl;
              userMarker = new mapLibLocal.Marker({ color: '#ff0000' })
                .setLngLat([longitude, latitude])
                .setPopup(
                  new mapLibLocal.Popup().setHTML('<h6>Your Location</h6>'),
                )
                .addTo(map)
                .togglePopup();
            }
            btnRecentre.disabled = false;
            btnRecentre.innerHTML = originalContent;
          },
          (error) => {
            console.warn('Could not get your location:', error.message);
            btnRecentre.disabled = false;
            btnRecentre.innerHTML = originalContent;
          },
          { timeout: 10000, enableHighAccuracy: true },
        );
      }
    });
  }

  const locateUser = (doPan = false) => {
    if (doPan) {
      const reportBtn = document.getElementById('reportSwarmBtn');
      if (reportBtn) {
        reportBtn.disabled = true;
        reportBtn.innerHTML =
          '<span class="spinner-border spinner-border-sm me-2"></span> Finding location...';
      }

      // Show modal immediately so user (and E2E tests) sees it's working
      const reportModalEl = document.getElementById('reportSwarmModal');
      if (reportModalEl && typeof bootstrap !== 'undefined') {
        try {
          const reportModal =
            bootstrap.Modal.getOrCreateInstance(reportModalEl);
          reportModal.show();
        } catch (e) {
          console.warn('Failed to show report modal:', e);
        }
      }
    }

    if (navigator.geolocation) {
      navigator.geolocation.getCurrentPosition(
        async (position) => {
          const { latitude, longitude } = position.coords;

          const reportBtn = document.getElementById('reportSwarmBtn');
          if (reportBtn) {
            reportBtn.disabled = false;
            reportBtn.innerHTML =
              '<i class="fa-solid fa-location-dot me-2"></i> Report a Swarm at Your Location';
          }

          if (doPan && map) {
            map.flyTo({ center: [longitude, latitude], zoom: 15 });

            if (userMarker) userMarker.remove();
            const mapLibLocal =
              typeof maplibregl !== 'undefined' ? maplibregl : mapboxgl;
            userMarker = new mapLibLocal.Marker({ color: '#ff0000' })
              .setLngLat([longitude, latitude])
              .setPopup(
                new mapLibLocal.Popup().setHTML('<h6>Your Location</h6>'),
              )
              .addTo(map)
              .togglePopup();

            const latInput = document.getElementById('latitude');
            const lngInput = document.getElementById('longitude');
            if (latInput) latInput.value = latitude;
            if (lngInput) lngInput.value = longitude;

            const intersectionInput = document.getElementById('intersection');
            if (intersectionInput) {
              const originalPlaceholder = intersectionInput.placeholder;
              intersectionInput.value = '';
              intersectionInput.placeholder = 'Fetching...';
              const intersection = await getNearestIntersection(
                latitude,
                longitude,
              );
              intersectionInput.value = intersection;
              intersectionInput.placeholder = originalPlaceholder;
            }
          }
        },
        (error) => {
          const reportBtn = document.getElementById('reportSwarmBtn');
          if (reportBtn) {
            reportBtn.disabled = false;
            reportBtn.innerHTML =
              '<i class="fa-solid fa-location-dot me-2"></i> Report a Swarm at Your Location';
          }
          console.warn('Could not get your location:', error.message);
        },
        { timeout: 10000, enableHighAccuracy: true },
      );
    } else {
      console.warn('Geolocation is not supported by this browser.');
    }
  };

  if (reportSwarmBtn) {
    reportSwarmBtn.addEventListener('click', () => locateUser(true));
  }

  // File Management
  const updateFileList = () => {
    if (selectedFiles.length > 0) {
      fileManagementArea.style.display = 'block';
      selectedFilesList.innerHTML = '';
      selectedFiles.forEach((file, index) => {
        const fileItem = document.createElement('div');
        fileItem.className =
          'd-flex justify-content-between align-items-center mb-2 p-2 border-bottom';
        const infoDiv = document.createElement('div');
        infoDiv.className = 'text-truncate me-2';
        infoDiv.style.maxWidth = '150px';
        const icon = document.createElement('i');
        icon.className = `${file.type.startsWith('image/') ? 'fa-solid fa-image text-primary' : 'fa-solid fa-video text-info'} me-2`;
        infoDiv.appendChild(icon);
        infoDiv.appendChild(document.createTextNode(`${file.name} `));
        const sizeSmall = document.createElement('small');
        sizeSmall.className = 'text-muted';
        sizeSmall.textContent = `(${(file.size / (1024 * 1024)).toFixed(2)} MB)`;
        infoDiv.appendChild(sizeSmall);

        const actionsDiv = document.createElement('div');
        const previewBtn = document.createElement('button');
        previewBtn.type = 'button';
        previewBtn.className =
          'btn btn-sm btn-outline-primary preview-file-btn me-1';
        previewBtn.setAttribute('data-index', String(index));
        previewBtn.setAttribute('aria-label', 'Preview file');
        previewBtn.title = 'Preview file';
        const previewIcon = document.createElement('i');
        previewIcon.className = 'fa-solid fa-eye';
        previewBtn.appendChild(previewIcon);

        const removeBtn = document.createElement('button');
        removeBtn.type = 'button';
        removeBtn.className = 'btn btn-sm btn-outline-danger remove-file-btn';
        removeBtn.setAttribute('data-index', String(index));
        removeBtn.setAttribute('aria-label', 'Remove file');
        const removeIcon = document.createElement('i');
        removeIcon.className = 'fa-solid fa-xmark';
        removeBtn.appendChild(removeIcon);

        actionsDiv.appendChild(previewBtn);
        actionsDiv.appendChild(removeBtn);

        fileItem.appendChild(infoDiv);
        fileItem.appendChild(actionsDiv);
        selectedFilesList.appendChild(fileItem);
      });
      totalFileCount.textContent = selectedFiles.length + ' file(s) ready';

      document.querySelectorAll('.remove-file-btn').forEach((btn) => {
        btn.addEventListener('click', (e) => {
          const index = parseInt(e.currentTarget.getAttribute('data-index'));
          selectedFiles.splice(index, 1);
          updateFileList();
        });
      });

      document.querySelectorAll('.preview-file-btn').forEach((btn) => {
        btn.addEventListener('click', (e) => {
          const index = parseInt(e.currentTarget.getAttribute('data-index'));
          const previewURLs = selectedFiles.map(
            (file) =>
              URL.createObjectURL(file) +
              (file.type.startsWith('video/') ? '#video' : '#image'),
          );
          openMediaViewer(previewURLs, index);
        });
      });
    } else {
      fileManagementArea.style.display = 'none';
      const notice = document.getElementById('speciesCheckNotice');
      if (notice) {
        notice.style.display = 'none';
        notice.textContent = '';
      }
    }
  };

  // Optional non-blocking pre-submit photo check (wasp/hornet/bumblebee warning)
  const checkSpeciesPhoto = async (file) => {
    const notice = document.getElementById('speciesCheckNotice');
    if (!notice || !file || !file.type || !file.type.startsWith('image/')) {
      return;
    }
    try {
      const fd = new FormData();
      fd.append('photo', file);
      const latEl = document.getElementById('latitude');
      const lngEl = document.getElementById('longitude');
      if (latEl && lngEl && latEl.value && lngEl.value) {
        fd.append('lat', latEl.value);
        fd.append('lng', lngEl.value);
      }
      const resp = await fetch('/api/media/classify', {
        method: 'POST',
        body: fd,
      });
      if (!resp.ok) return;
      const data = await resp.json();
      const formatted = globalThis.SwarmMapHelpers.formatSpeciesNotice(data);
      if (!formatted.visible) {
        notice.style.display = 'none';
        return;
      }
      notice.className = formatted.className;
      notice.textContent = formatted.text;
      notice.style.display = 'block';
    } catch {
      notice.style.display = 'none';
    }
  };

  if (galleryInput) {
    galleryInput.addEventListener('change', (e) => {
      let firstImage = null;
      for (let i = 0; i < e.target.files.length; i++) {
        const file = e.target.files[i];
        if (file.size > 50 * 1024 * 1024) {
          alert(`File ${file.name} is too large (max 50MB)`);
          continue;
        }
        selectedFiles.push(file);
        if (!firstImage && file.type && file.type.startsWith('image/')) {
          firstImage = file;
        }
      }
      updateFileList();
      if (firstImage) checkSpeciesPhoto(firstImage);
      galleryInput.value = '';
    });
  }

  if (cameraInput) {
    cameraInput.addEventListener('change', (e) => {
      if (e.target.files.length > 0) {
        const file = e.target.files[0];
        if (file.size > 50 * 1024 * 1024) {
          alert('File is too large (max 50MB)');
        } else {
          selectedFiles.push(file);
          updateFileList();
          checkSpeciesPhoto(file);
        }
      }
      cameraInput.value = '';
    });
  }

  if (videoInput) {
    videoInput.addEventListener('change', (e) => {
      if (e.target.files.length > 0) {
        const file = e.target.files[0];
        if (file.size > 50 * 1024 * 1024) {
          alert('Video file is too large (max 50MB)');
        } else {
          selectedFiles.push(file);
          updateFileList();
        }
      }
      videoInput.value = '';
    });
  }

  if (clearAllFilesBtn) {
    clearAllFilesBtn.addEventListener('click', () => {
      if (confirm('Are you sure you want to clear all selected files?')) {
        selectedFiles = [];
        updateFileList();
      }
    });
  }

  if (reportSwarmForm) {
    let isSubmittingSwarm = false;
    reportSwarmForm.addEventListener('submit', async function (e) {
      e.preventDefault();
      if (isSubmittingSwarm) {
        return;
      }
      isSubmittingSwarm = true;

      const submitBtn =
        reportSwarmForm.querySelector('button[type="submit"]') ||
        document.querySelector('button[type="submit"][form="reportSwarmForm"]');
      const originalBtnText = submitBtn ? submitBtn.innerHTML : '';
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML =
          '<span class="spinner-border spinner-border-sm" role="status" aria-hidden="true"></span> Submitting...';
      }

      try {
        const formData = new FormData(reportSwarmForm);
        formData.delete('media');
        selectedFiles.forEach((file) => {
          formData.append('media', file);
        });

        const extractErrorMessage = async (response, fallback) => {
          const text = (await response.text()).trim();
          if (!text) return fallback;
          try {
            const parsed = JSON.parse(text);
            if (
              parsed &&
              typeof parsed.error === 'string' &&
              parsed.error.trim()
            ) {
              return parsed.error.trim();
            }
          } catch {
            // Plain-text error response; return as-is.
          }
          return text;
        };

        const prepareResponse = await fetch('/prepare_swarm', {
          method: 'POST',
          body: formData,
        });
        if (!prepareResponse.ok) {
          throw new Error(
            await extractErrorMessage(
              prepareResponse,
              'Failed to prepare report',
            ),
          );
        }
        const prepareData = await prepareResponse.json();

        const confirmFormData = new URLSearchParams();
        confirmFormData.append('referenceID', prepareData.referenceID);
        confirmFormData.append('description', prepareData.description);
        confirmFormData.append('latitude', prepareData.latitude);
        confirmFormData.append('longitude', prepareData.longitude);
        confirmFormData.append('intersection', prepareData.nearestIntersection);
        confirmFormData.append(
          'reporterName',
          document.getElementById('reporterName').value,
        );
        confirmFormData.append(
          'reporterEmail',
          document.getElementById('reporterEmail').value,
        );
        confirmFormData.append(
          'reporterPhone',
          document.getElementById('reporterPhone').value,
        );
        // Reporter session attribution is derived server-side from the HttpOnly cookie.
        const turnstileInput = document.querySelector(
          '#reportSwarmForm input[name="cf-turnstile-response"]',
        );
        if (turnstileInput && turnstileInput.value) {
          confirmFormData.append('turnstileToken', turnstileInput.value);
        }

        if (prepareData.mediaURLs) {
          prepareData.mediaURLs.forEach((url) => {
            confirmFormData.append('mediaURLs', url);
          });
        }

        const confirmResponse = await fetch('/confirm_swarm', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: confirmFormData,
        });

        if (confirmResponse.status === 428) {
          const smsPayload = await confirmResponse.json().catch(() => ({}));
          if (smsPayload.requiresSmsVerification) {
            const smsBox = document.getElementById('smsVerifySection');
            const smsLabel = document.getElementById('smsVerifyPhoneLabel');
            const smsStatus = document.getElementById('smsVerifyStatus');
            if (smsBox && smsLabel) {
              smsLabel.textContent =
                smsPayload.phoneE164 ||
                document.getElementById('reporterPhone').value;
              smsBox.style.display = 'block';
              if (smsStatus) {
                smsStatus.textContent =
                  'Tap "Send code" to receive a one-time SMS, confirm it, then press Submit Report again.';
              }
            }
            if (submitBtn) {
              submitBtn.disabled = false;
              submitBtn.innerHTML = originalBtnText;
            }
            return;
          }
        }

        if (!confirmResponse.ok) {
          throw new Error(
            await extractErrorMessage(
              confirmResponse,
              'Failed to confirm report',
            ),
          );
        }

        sessionStorage.removeItem(CACHE_KEY_BASE);
        sessionStorage.removeItem(`${CACHE_KEY_BASE}_collector`);

        alert('Swarm report submitted successfully!');
        reportSwarmForm.reset();
        selectedFiles = [];
        updateFileList();

        const reportModalEl = document.getElementById('reportSwarmModal');
        if (reportModalEl && typeof bootstrap !== 'undefined') {
          const reportModal = bootstrap.Modal.getInstance(reportModalEl);
          if (reportModal) reportModal.hide();
        }

        window.location.reload();
      } catch (error) {
        console.warn('Error submitting report:', error);
        alert('Error: ' + error.message);
      } finally {
        isSubmittingSwarm = false;
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = originalBtnText;
        }
      }
    });
  }

  // Media Viewer
  let currentMediaIndex = 0;
  let mediaURLs = [];

  const isSafeMediaURL = (raw) =>
    globalThis.SwarmMapHelpers.isSafeMediaURL(raw, window.location.hostname);

  const updateMediaViewer = () => {
    const imgViewer = document.getElementById('media-viewer');
    const videoViewer = document.getElementById('video-viewer');
    const counter = document.getElementById('media-counter');
    const url = mediaURLs[currentMediaIndex];

    imgViewer.style.display = 'none';
    videoViewer.style.display = 'none';
    if (videoViewer.pause) videoViewer.pause();

    if (!isSafeMediaURL(url)) {
      console.warn('Blocked unsafe media URL scheme');
      imgViewer.removeAttribute('src');
      videoViewer.removeAttribute('src');
      counter.textContent = `${currentMediaIndex + 1} of ${mediaURLs.length}`;
      return;
    }

    const isVideo = globalThis.SwarmMapHelpers.isVideoMediaURL(url);

    if (isVideo) {
      videoViewer.src = url;
      videoViewer.style.display = 'block';
    } else {
      imgViewer.src = url;
      imgViewer.style.display = 'block';
    }

    counter.textContent = `${currentMediaIndex + 1} of ${mediaURLs.length}`;
    document
      .querySelectorAll('.media-nav')
      .forEach(
        (btn) => (btn.style.display = mediaURLs.length > 1 ? 'block' : 'none'),
      );
  };

  const navigateMedia = (step) => {
    currentMediaIndex =
      (currentMediaIndex + step + mediaURLs.length) % mediaURLs.length;
    updateMediaViewer();
  };

  const openMediaViewer = (urls, startIndex = 0) => {
    mediaURLs = urls;
    currentMediaIndex = startIndex;
    updateMediaViewer();
    const mediaModalEl = document.getElementById('media-viewer-modal');
    if (mediaModalEl && typeof bootstrap !== 'undefined') {
      try {
        const mediaModal = bootstrap.Modal.getOrCreateInstance(mediaModalEl);
        mediaModal.show();
      } catch (e) {
        console.warn('Failed to show media modal:', e);
      }
    }
  };

  document
    .querySelectorAll('.media-nav.prev')
    .forEach((btn) => btn.addEventListener('click', () => navigateMedia(-1)));
  document
    .querySelectorAll('.media-nav.next')
    .forEach((btn) => btn.addEventListener('click', () => navigateMedia(1)));

  document.addEventListener('click', function (e) {
    const btn = e.target.closest('.view-media-btn');
    if (btn) {
      try {
        const raw =
          btn.getAttribute('data-media-items') ||
          btn.getAttribute('data-media-urls');
        const urls = JSON.parse(raw);
        openMediaViewer(urls);
      } catch (err) {
        console.warn('Error parsing media URLs:', err);
      }
    }
  });

  locateUser(false);

  (function trackVisit() {
    let visitorId = localStorage.getItem('utba_visitor_id');
    if (!visitorId || visitorId === 'null') {
      if (typeof crypto !== 'undefined' && crypto.randomUUID) {
        visitorId = crypto.randomUUID();
      } else if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
        const bytes = new Uint8Array(16);
        crypto.getRandomValues(bytes);
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0'));
        visitorId = [
          hex.slice(0, 4).join(''),
          hex.slice(4, 6).join(''),
          hex.slice(6, 8).join(''),
          hex.slice(8, 10).join(''),
          hex.slice(10, 16).join(''),
        ].join('-');
      } else {
        console.warn('Web Crypto API unavailable; skipping visitor ID.');
        return;
      }
      localStorage.setItem('utba_visitor_id', visitorId);
    }
    fetch('/api/track_visit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ visitorId: visitorId }),
    }).catch((err) => console.warn('Failed to track visit:', err));
  })();

  (function trackPageAndClicks() {
    const sendAnalyticsEvent = (type, key, referrer) => {
      const payload = JSON.stringify({
        type: type,
        key: key,
        referrer: referrer || '',
      });
      try {
        if (navigator.sendBeacon) {
          const blob = new Blob([payload], { type: 'application/json' });
          if (navigator.sendBeacon('/api/track_event', blob)) return;
        }
      } catch {
        // Fall through to keepalive fetch
      }
      fetch('/api/track_event', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload,
        keepalive: true,
      }).catch(() => {});
    };

    const resolvePageKey = (pathname) => {
      const path = String(pathname || '/').replace(/\/+$/, '') || '/';
      if (path === '/') return 'home';
      if (path === '/map') return 'map';
      if (path === '/about') return 'about';
      if (path === '/register') return 'register';
      if (path === '/terms') return 'terms';
      if (path === '/privacy') return 'privacy';
      if (path === '/changelog') return 'changelog';
      if (path === '/login') return 'login';
      if (path === '/dashboard') return 'dashboard';
      if (/^\/c\/[^/]+\/terms$/i.test(path)) return 'club_terms';
      return '';
    };

    const classifyReferrer = () => {
      if (!document.referrer) return 'direct';
      try {
        const host = new URL(document.referrer).hostname.toLowerCase();
        if (host === window.location.hostname.toLowerCase()) return 'direct';
        if (
          /(google\.|bing\.com|duckduckgo\.com|yahoo\.|ecosia\.org|startpage\.com|brave\.com|qwant\.com)/.test(
            host,
          )
        ) {
          return 'search';
        }
        if (
          /(facebook\.com|fb\.com|instagram\.com|twitter\.com|x\.com|t\.co|reddit\.com|linkedin\.com|threads\.net|bsky\.app|mastodon\.|tiktok\.com|youtube\.com|youtu\.be|nextdoor\.com)/.test(
            host,
          )
        ) {
          return 'social';
        }
        return 'other';
      } catch {
        return 'other';
      }
    };

    const pageKey = resolvePageKey(window.location.pathname);
    if (pageKey) {
      sendAnalyticsEvent('page_view', pageKey, classifyReferrer());
    }

    document.addEventListener('click', (e) => {
      const target = e.target;
      if (!target || typeof target.closest !== 'function') return;

      const explicit = target.closest('[data-track]');
      if (explicit) {
        sendAnalyticsEvent('click', explicit.getAttribute('data-track'));
        return;
      }
      if (target.closest('#reportSwarmBtn')) {
        sendAnalyticsEvent('click', 'report_swarm_open');
        return;
      }
      if (target.closest('#findHubBtn')) {
        sendAnalyticsEvent('click', 'find_hub');
        return;
      }
      if (target.closest('[data-bs-target="#applyOrgModal"]')) {
        sendAnalyticsEvent('click', 'club_setup_open');
        return;
      }
      const claimForm = target.closest(
        'form[action="/assign_swarm"] button[type="submit"], form[action="/claim_swarm"] button[type="submit"]',
      );
      if (claimForm && /claim/i.test(claimForm.textContent || '')) {
        sendAnalyticsEvent('click', 'claim_swarm');
        return;
      }
      const capturedBtn = target.closest(
        'form[action="/update_swarm_status"] button[type="submit"]',
      );
      if (capturedBtn && /capture/i.test(capturedBtn.textContent || '')) {
        sendAnalyticsEvent('click', 'mark_captured');
        return;
      }
      const link = target.closest('a[href]');
      if (!link) return;
      const href = link.getAttribute('href') || '';
      if (href === '/map') {
        sendAnalyticsEvent('click', 'open_live_map');
      } else if (href === '/register' || href.startsWith('/register?')) {
        sendAnalyticsEvent('click', 'become_collector');
      } else if (/^\/c\/[^/]+\/terms$/i.test(href)) {
        sendAnalyticsEvent('click', 'club_terms_click');
      } else if (href.startsWith('tel:')) {
        sendAnalyticsEvent('click', 'call_reporter');
      } else if (href.includes('google.com/maps/search')) {
        sendAnalyticsEvent('click', 'directions_click');
      } else if (href.includes('docs.beeswarmmap.org')) {
        sendAnalyticsEvent('click', 'docs_click');
      } else if (href.includes('github.com/fkcurrie/utba-swarmmap')) {
        sendAnalyticsEvent('click', 'github_click');
      }
    });

    const reportFormEl = document.getElementById('reportSwarmForm');
    if (reportFormEl) {
      reportFormEl.addEventListener('submit', () =>
        sendAnalyticsEvent('click', 'report_swarm_submit'),
      );
    }
    const clubFormEl = document.getElementById('applyOrgForm');
    if (clubFormEl) {
      clubFormEl.addEventListener('submit', () =>
        sendAnalyticsEvent('click', 'club_setup_submit'),
      );
    }
  })();

  (function wireAdaptiveSmsVerify() {
    const sendBtn = document.getElementById('sendSmsCodeBtn');
    const checkBtn = document.getElementById('checkSmsCodeBtn');
    const codeInput = document.getElementById('smsVerifyCodeInput');
    const phoneInput = document.getElementById('reporterPhone');
    const statusEl = document.getElementById('smsVerifyStatus');
    if (!sendBtn || !checkBtn || !codeInput || !phoneInput || !statusEl) return;

    sendBtn.addEventListener('click', async () => {
      sendBtn.disabled = true;
      statusEl.textContent = 'Sending code…';
      try {
        const resp = await fetch('/api/verify/sms/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ phone: phoneInput.value }),
        });
        const body = await resp.json().catch(() => ({}));
        statusEl.textContent = resp.ok
          ? 'Code sent — enter it above and tap Confirm code.'
          : body.error || 'Could not send verification code.';
      } catch {
        statusEl.textContent = 'Network error sending verification code.';
      } finally {
        sendBtn.disabled = false;
      }
    });

    checkBtn.addEventListener('click', async () => {
      checkBtn.disabled = true;
      statusEl.textContent = 'Checking code…';
      try {
        const resp = await fetch('/api/verify/sms/check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            phone: phoneInput.value,
            code: codeInput.value,
          }),
        });
        const body = await resp.json().catch(() => ({}));
        statusEl.textContent = resp.ok
          ? 'Phone confirmed! Tap Submit Report to finish.'
          : body.error || 'Incorrect verification code.';
      } catch {
        statusEl.textContent = 'Network error checking verification code.';
      } finally {
        checkBtn.disabled = false;
      }
    });
  })();
});

async function getNearestIntersection(lat, lng) {
  if (window.MAPBOX_TOKEN && window.MAPBOX_TOKEN !== '') {
    try {
      const response = await fetch(
        `https://api.mapbox.com/geocoding/v5/mapbox.places/${lng},${lat}.json?access_token=${window.MAPBOX_TOKEN}&types=address,neighborhood,locality`,
      );
      if (!response.ok) throw new Error('Mapbox Geocoding error');
      const data = await response.json();
      if (data.features && data.features.length > 0)
        return data.features[0].place_name;
    } catch (error) {
      console.warn('Error getting intersection from Mapbox:', error);
    }
  }

  try {
    const response = await fetch(
      `https://nominatim.openstreetmap.org/reverse?format=json&lat=${lat}&lon=${lng}`,
    );
    if (!response.ok) throw new Error('Nominatim error');
    const data = await response.json();
    return data.display_name || 'Unknown location';
  } catch (error) {
    console.warn('Error getting intersection:', error);
    return 'Could not fetch location';
  }
}
