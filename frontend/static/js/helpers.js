// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

(function (root, factory) {
  const exports = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = exports;
  }
  root.SwarmMapHelpers = exports;
})(typeof globalThis !== 'undefined' ? globalThis : window, function () {
  const parseProp = (prop) => {
    if (typeof prop === 'string') {
      try {
        const parsed = JSON.parse(prop);
        return Array.isArray(parsed) ? parsed : [];
      } catch {
        return [];
      }
    }
    return Array.isArray(prop) ? prop : [];
  };

  const isSafeMediaURL = (raw, hostname = '') => {
    if (typeof raw !== 'string' || !raw) return false;
    const isLocalPage = hostname === 'localhost' || hostname === '127.0.0.1';
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === 'https:' || parsed.protocol === 'blob:') {
        return true;
      }
      return (
        isLocalPage &&
        parsed.protocol === 'http:' &&
        (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
      );
    } catch {
      return false;
    }
  };

  const formatSpeciesNotice = (data) => {
    if (!data || data.skipped || !data.message) {
      return { visible: false, className: '', text: '' };
    }
    return {
      visible: true,
      className: data.warn
        ? 'alert alert-warning small mt-2 mb-0'
        : 'alert alert-success small mt-2 mb-0',
      text: String(data.message),
    };
  };

  const buildClubFeatures = (orgs) => {
    if (!Array.isArray(orgs)) return [];
    return orgs
      .filter((org) => {
        const lat = org && org.defaultCenter && org.defaultCenter.lat;
        const lng = org && org.defaultCenter && org.defaultCenter.lng;
        return (
          typeof lat === 'number' &&
          typeof lng === 'number' &&
          lat >= -90 &&
          lat <= 90 &&
          lng >= -180 &&
          lng <= 180
        );
      })
      .map((org) => ({
        type: 'Feature',
        geometry: {
          type: 'Point',
          coordinates: [org.defaultCenter.lng, org.defaultCenter.lat],
        },
        properties: {
          name: org.name || '',
          orgType: org.orgType || 'Club',
          preferredCountry: org.preferredCountry || '',
          dataRegion: org.dataRegion || '',
          radiusKm:
            org.serviceArea && org.serviceArea.radiusKm
              ? org.serviceArea.radiusKm
              : '',
        },
      }));
  };

  const geolocationFallbackMessage = (errorCode) => {
    if (errorCode === 1) {
      return 'Location permission denied. Tap the map to place the pin manually.';
    }
    if (errorCode === 2) {
      return 'Could not determine your location. Tap the map to place the pin manually.';
    }
    return 'Location timed out. Tap the map to place the pin manually.';
  };

  const VIDEO_EXT_RE = /\.(mp4|webm|mov|avi|3gp|mpeg|ogv|ts|mkv|m4v)$/;

  const isVideoMediaURL = (raw) => {
    if (typeof raw !== 'string' || !raw) return false;
    try {
      const parsed = new URL(raw);
      if (parsed.hash === '#video') return true;
      if (parsed.hash === '#image') return false;
      return VIDEO_EXT_RE.test(parsed.pathname.toLowerCase());
    } catch {
      return false;
    }
  };

  return {
    parseProp,
    isSafeMediaURL,
    isVideoMediaURL,
    formatSpeciesNotice,
    buildClubFeatures,
    geolocationFallbackMessage,
  };
});
