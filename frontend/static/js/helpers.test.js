// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  parseProp,
  isSafeMediaURL,
  isVideoMediaURL,
  formatSpeciesNotice,
  buildClubFeatures,
  geolocationFallbackMessage,
  slugifyClubName,
  formatCountryHostingSummary,
} = require('./helpers.js');

test('parseProp handles arrays, JSON strings, and invalid input', () => {
  assert.deepEqual(parseProp(['a', 'b']), ['a', 'b']);
  assert.deepEqual(parseProp('["x","y"]'), ['x', 'y']);
  assert.deepEqual(parseProp('{"not":"array"}'), []);
  assert.deepEqual(parseProp('{bad json'), []);
  assert.deepEqual(parseProp(null), []);
});

test('isSafeMediaURL allows https/blob, localhost http only on local pages, blocks javascript:', () => {
  assert.equal(isSafeMediaURL('https://storage.googleapis.com/a.jpg'), true);
  assert.equal(isSafeMediaURL('blob:https://beeswarmmap.org/uuid'), true);
  assert.equal(isSafeMediaURL('javascript:alert(1)'), false);
  assert.equal(isSafeMediaURL('data:image/svg+xml,<svg/>'), false);
  assert.equal(
    isSafeMediaURL('http://localhost:4443/obj.jpg', 'localhost'),
    true,
  );
  assert.equal(
    isSafeMediaURL('http://localhost:4443/obj.jpg', 'www.beeswarmmap.org'),
    false,
  );
  assert.equal(
    isSafeMediaURL('http://evil.example/obj.jpg', 'localhost'),
    false,
  );
  assert.equal(isSafeMediaURL('', 'localhost'), false);
});

test('formatSpeciesNotice maps warning, honeybee, and skipped payloads safely', () => {
  assert.deepEqual(formatSpeciesNotice({ skipped: true }), {
    visible: false,
    className: '',
    text: '',
  });
  assert.deepEqual(formatSpeciesNotice(null), {
    visible: false,
    className: '',
    text: '',
  });

  const warn = formatSpeciesNotice({
    warn: true,
    message: 'This looks like a wasp nest.',
  });
  assert.equal(warn.visible, true);
  assert.match(warn.className, /alert-warning/);
  assert.equal(warn.text, 'This looks like a wasp nest.');

  const ok = formatSpeciesNotice({
    warn: false,
    message: 'Looks like a honeybee swarm.',
  });
  assert.equal(ok.visible, true);
  assert.match(ok.className, /alert-success/);
});

test('buildClubFeatures filters invalid coordinates and preserves GeoJSON order', () => {
  const features = buildClubFeatures([
    {
      name: 'Cape Bee Club',
      orgType: 'Association',
      preferredCountry: 'ZA',
      dataRegion: 'africa-south1',
      defaultCenter: { lat: -33.9249, lng: 18.4241 },
      serviceArea: { radiusKm: 40 },
    },
    { name: 'Out of bounds', defaultCenter: { lat: 95, lng: 0 } },
    { name: 'Missing centre' },
  ]);
  assert.equal(features.length, 1);
  assert.deepEqual(features[0].geometry.coordinates, [18.4241, -33.9249]);
  assert.equal(features[0].properties.name, 'Cape Bee Club');
  assert.equal(features[0].properties.radiusKm, 40);
  assert.deepEqual(buildClubFeatures(null), []);
});

test('geolocationFallbackMessage returns actionable plain-English prompts', () => {
  assert.match(geolocationFallbackMessage(1), /permission denied/i);
  assert.match(geolocationFallbackMessage(2), /Could not determine/i);
  assert.match(geolocationFallbackMessage(3), /timed out/i);
});

test('slugifyClubName creates clean URL slugs and strips accents', () => {
  assert.equal(
    slugifyClubName('Cotswolds Beekeepers Association'),
    'cotswolds-beekeepers-association',
  );
  assert.equal(slugifyClubName('Apiculteurs Québec!'), 'apiculteurs-quebec');
  assert.equal(slugifyClubName('  ---  '), '');
  assert.equal(slugifyClubName('A'.repeat(80)).length, 50);
  assert.equal(slugifyClubName(null), '');
});

test('formatCountryHostingSummary distinguishes live and interim hubs', () => {
  const live = formatCountryHostingSummary({
    countryCode: 'ZA',
    countryName: 'South Africa',
    fallbackPod: 'eur',
    live: true,
  });
  assert.equal(live.live, true);
  assert.equal(live.canRequestLocal, false);
  assert.match(live.message, /Hosted locally in South Africa/i);

  const interim = formatCountryHostingSummary({
    countryCode: 'GB',
    countryName: 'United Kingdom',
    fallbackPod: 'eur',
    live: false,
  });
  assert.equal(interim.live, false);
  assert.equal(interim.fallbackPod, 'eur');
  assert.equal(interim.canRequestLocal, true);
  assert.match(interim.message, /Belgium/i);
});

test('isVideoMediaURL handles V4 signed URLs, blob fragments, and misleading filenames', () => {
  assert.equal(
    isVideoMediaURL(
      'https://storage.googleapis.com/bucket/id/clip.mp4?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=abc',
    ),
    true,
  );
  assert.equal(
    isVideoMediaURL(
      'https://storage.googleapis.com/bucket/id/clip.MOV?X-Goog-Signature=abc',
    ),
    true,
  );
  assert.equal(
    isVideoMediaURL(
      'https://storage.googleapis.com/bucket/id/video-frame.png?X-Goog-Signature=abc',
    ),
    false,
  );
  assert.equal(isVideoMediaURL('blob:https://beeswarmmap.org/123#video'), true);
  assert.equal(
    isVideoMediaURL('blob:https://beeswarmmap.org/123#image'),
    false,
  );
  assert.equal(isVideoMediaURL('not a url'), false);
  assert.equal(isVideoMediaURL(''), false);
});
