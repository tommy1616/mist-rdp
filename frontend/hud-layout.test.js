// Run with: node --test frontend/hud-layout.test.js
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const hud = require('./hud-layout.js');

// Natural widths for compact levels 0..8 (synthetic but realistic).
const WIDTHS = [720, 640, 590, 540, 500, 460, 400, 340, 300];
const MIN = WIDTHS[8];

function close(actual, expected, message) {
  assert.ok(Math.abs(actual - expected) < 1e-9,
    `${message || 'value'}: expected ${expected}, got ${actual}`);
}

test('default layout is centered with natural width', () => {
  assert.deepEqual(hud.defaultLayout(), { center: 0.5, width: null });
  assert.deepEqual(hud.parseLayout('{"center":0.5,"width":null}'), { center: 0.5, width: null });
  assert.deepEqual(hud.geometryFor(1200, WIDTHS, hud.defaultLayout()), {
    left: 240,
    width: 720,
    center: 0.5,
    compact: 0,
    minWidth: MIN,
    maxWidth: 1184,
  });
});

test('parseLayout accepts valid values and defaults on any bad or out-of-range value', () => {
  assert.deepEqual(hud.parseLayout({ center: 0, width: 1 }), { center: 0, width: 1 });
  assert.deepEqual(hud.parseLayout({ center: 1, width: hud.MAX_STORED_WIDTH, extra: true }),
    { center: 1, width: hud.MAX_STORED_WIDTH });
  assert.deepEqual(hud.parseLayout({ center: 0.25, width: 640.5 }), { center: 0.25, width: 640.5 });

  const bad = [
    undefined, null, '', '{', 'null', '[]', '{}', 'true', '{"center":0.5}',
    { center: 0.5 }, { width: null }, [],
    { center: NaN, width: null }, { center: Infinity, width: null }, { center: -0.01, width: null },
    { center: 1.01, width: null }, { center: '0.5', width: null }, { center: null, width: null },
    { center: 0.5, width: NaN }, { center: 0.5, width: Infinity }, { center: 0.5, width: -1 },
    { center: 0.5, width: 0 }, { center: 0.5, width: hud.MAX_STORED_WIDTH + 1 },
    { center: 0.5, width: '500' }, { center: 0.5, width: undefined }, { center: 0.5, width: false },
  ];
  for (const value of bad) {
    assert.deepEqual(hud.parseLayout(value), hud.defaultLayout(), `input: ${String(value)}`);
  }
  assert.deepEqual(hud.parseLayout('{"center":0.5,"extra":1}'), hud.defaultLayout());
  assert.deepEqual(hud.parseLayout('{"center":0.5,"width":null,"extra":1}'),
    { center: 0.5, width: null });
});

test('layout storage is defensive and uses the documented JSON format', () => {
  const map = new Map();
  const storage = {
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => { map.set(key, value); },
  };
  assert.deepEqual(hud.loadLayout(storage), hud.defaultLayout());
  assert.equal(hud.saveLayout(storage, { center: 0.25, width: null }), true);
  assert.equal(map.has(hud.LAYOUT_STORAGE_KEY), true);
  assert.equal(map.get(hud.LAYOUT_STORAGE_KEY), '{"center":0.25,"width":null}');
  assert.deepEqual(hud.loadLayout(storage), { center: 0.25, width: null });
  assert.equal(hud.saveLayout(storage, { center: 0.8, width: 640 }), true);
  assert.equal(map.get(hud.LAYOUT_STORAGE_KEY), '{"center":0.8,"width":640}');
  assert.deepEqual(hud.loadLayout(storage), { center: 0.8, width: 640 });

  map.set(hud.LAYOUT_STORAGE_KEY, '{broken');
  assert.deepEqual(hud.loadLayout(storage), hud.defaultLayout());
  map.set(hud.LAYOUT_STORAGE_KEY, '{"center":2,"width":-5}');
  assert.deepEqual(hud.loadLayout(storage), hud.defaultLayout());

  const throws = {
    getItem() { throw new Error('blocked'); },
    setItem() { throw new Error('quota'); },
  };
  assert.deepEqual(hud.loadLayout(throws), hud.defaultLayout());
  assert.equal(hud.saveLayout(throws, { center: 0.2, width: 500 }), false);
  assert.deepEqual(hud.loadLayout(null), hud.defaultLayout());
  assert.equal(hud.saveLayout(null, { center: 0.2, width: 500 }), false);
});

test('compact level uses measured widths and collapses in the required order', () => {
  assert.equal(hud.COMPACT_LEVELS, 8);
  assert.deepEqual(hud.COMPACT_CLASSES, [
    'hud-hide-telemetry', 'hud-hide-share', 'hud-hide-screenshot', 'hud-hide-cad',
    'hud-icon-only', 'hud-hide-lossless', 'hud-hide-audio', 'hud-hide-resolution',
    'hud-hide-separators',
  ]);
  assert.equal(hud.compactLevelFor(WIDTHS, 1184), 0);
  assert.equal(hud.compactLevelFor(WIDTHS, 720), 0);
  assert.equal(hud.compactLevelFor(WIDTHS, 719), 1);
  assert.equal(hud.compactLevelFor(WIDTHS, 640), 1);
  assert.equal(hud.compactLevelFor(WIDTHS, 639), 2);
  assert.equal(hud.compactLevelFor(WIDTHS, 590), 2);
  assert.equal(hud.compactLevelFor(WIDTHS, 589), 3);
  assert.equal(hud.compactLevelFor(WIDTHS, 540), 3);
  assert.equal(hud.compactLevelFor(WIDTHS, 539), 4);
  assert.equal(hud.compactLevelFor(WIDTHS, 500), 4);
  assert.equal(hud.compactLevelFor(WIDTHS, 499), 5);
  assert.equal(hud.compactLevelFor(WIDTHS, 460), 5);
  assert.equal(hud.compactLevelFor(WIDTHS, 459), 6);
  assert.equal(hud.compactLevelFor(WIDTHS, 400), 6);
  assert.equal(hud.compactLevelFor(WIDTHS, 399), 7);
  assert.equal(hud.compactLevelFor(WIDTHS, 340), 7);
  assert.equal(hud.compactLevelFor(WIDTHS, 339), 8);
  assert.equal(hud.compactLevelFor(WIDTHS, MIN), 8);
  assert.equal(hud.compactLevelFor(WIDTHS, 0), 8);
  assert.equal(hud.compactLevelFor(WIDTHS, NaN), 8);
});

test('default width stays natural and collapses secondary items when the stage is narrow', () => {
  const prefs = hud.defaultLayout();

  let g = hud.geometryFor(700, WIDTHS, prefs);
  assert.equal(g.compact, 1); // telemetry hidden, width is now the compact natural width
  assert.equal(g.width, 640);
  assert.equal(g.left, 30);
  close(g.center, 0.5);

  g = hud.geometryFor(650, WIDTHS, prefs);
  assert.equal(g.compact, 2);
  assert.equal(g.width, 590);
  assert.equal(g.left, 30);

  g = hud.geometryFor(600, WIDTHS, prefs);
  assert.equal(g.compact, 3);
  assert.equal(g.width, 540);
  assert.equal(g.left, 30);

  // Default preference is never changed by reading geometry.
  assert.deepEqual(prefs, { center: 0.5, width: null });
});

test('explicit width can grow past natural width and is clamped to stage minus 16', () => {
  let g = hud.geometryFor(1200, WIDTHS, { center: 0.5, width: 1000 });
  assert.equal(g.compact, 0);
  assert.equal(g.width, 1000);
  assert.equal(g.left, 100);
  close(g.center, 0.5);

  g = hud.geometryFor(1200, WIDTHS, { center: 0.5, width: 5000 });
  assert.equal(g.width, 1184);
  assert.equal(g.left, 8);
  assert.equal(g.maxWidth, 1184);
  close(g.center, 0.5);

  g = hud.geometryFor(1200, WIDTHS, { center: 0.5, width: 1 });
  assert.equal(g.width, MIN);
  assert.equal(g.compact, 8);
  close(g.center, 0.5);

  g = hud.geometryFor(500, WIDTHS, { center: 0.5, width: 1000 });
  assert.equal(g.width, 484);
  assert.equal(g.left, 8);
  assert.equal(g.maxWidth, 484);
});

test('horizontal move uses center ratio and clamps 8px inside the stage', () => {
  let next = hud.moveLayout(1000, 400, { center: 0.5, width: null }, 300, 100);
  close(next.center, 0.4);
  assert.equal(next.width, null);

  next = hud.moveLayout(1000, 400, { center: 0.5, width: null }, 0, 100);
  close(next.center, 208 / 1000);

  next = hud.moveLayout(1000, 400, { center: 0.9, width: 900 }, 2000, 50);
  close(next.center, 792 / 1000);
  assert.equal(next.width, 900, 'temporarily clamped displayed width does not overwrite preference');

  next = hud.moveLayout(1000, 400, { center: 0.5, width: 400 }, 450, 200);
  close(next.center, 0.45);
  assert.equal(next.width, 400);

  // A moved preference round-trips through geometry at the same stage size.
  const g = hud.geometryFor(1000, WIDTHS, { center: 0.4, width: 400 });
  assert.equal(g.left, 200);
  assert.equal(g.width, 400);
  close(g.center, 0.4);
});

test('right-edge resize keeps the left edge fixed', () => {
  let next = hud.resizeLayout(1000, 300, 300, 'right', 800, -2, MIN);
  assert.equal(next.width, 502);
  close(next.center, (300 + 251) / 1000);

  next = hud.resizeLayout(1000, 300, 300, 'right', 450, -2, MIN);
  assert.equal(next.width, MIN);
  close(next.center, (300 + MIN / 2) / 1000);

  next = hud.resizeLayout(1000, 300, 300, 'right', 2000, -2, MIN);
  assert.equal(next.width, 692); // right edge stops at 1000 - 8, left stays at 300
  close(next.center, (300 + 692 / 2) / 1000);

  const g = hud.geometryFor(1000, WIDTHS, next);
  assert.equal(g.left, 300);
  assert.equal(g.width, 692);
  assert.equal(g.left + g.width, 992);
});

test('left-edge resize keeps the right edge fixed', () => {
  let next = hud.resizeLayout(1000, 300, 300, 'left', 100, 2, MIN);
  assert.equal(next.width, 502);
  close(next.center, (98 + 251) / 1000);

  next = hud.resizeLayout(1000, 300, 300, 'left', 550, 2, MIN);
  assert.equal(next.width, MIN);
  close(next.center, (300 + MIN / 2) / 1000);

  next = hud.resizeLayout(1000, 300, 300, 'left', -500, 2, MIN);
  assert.equal(next.width, 592); // left edge stops at 8, right stays at 600
  close(next.center, (8 + 296) / 1000);

  const g = hud.geometryFor(1000, WIDTHS, next);
  assert.equal(g.left, 8);
  assert.equal(g.width, 592);
  assert.equal(g.left + g.width, 600);
});

test('smaller stage clamps only display geometry and restores preferences when enlarged', () => {
  const prefs = { center: 0.6, width: 800 };
  let g = hud.geometryFor(1400, WIDTHS, prefs);
  assert.equal(g.width, 800);
  assert.equal(g.left, 440);
  close(g.center, 0.6);

  g = hud.geometryFor(700, WIDTHS, prefs);
  assert.equal(g.width, 684); // 700 - 16
  assert.equal(g.left, 8);
  close(g.center, 0.5);
  assert.deepEqual(prefs, { center: 0.6, width: 800 });

  g = hud.geometryFor(1400, WIDTHS, prefs);
  assert.equal(g.width, 800);
  assert.equal(g.left, 440);
  close(g.center, 0.6);

  // Center is likewise only clamped for display.
  const shifted = { center: 0.8, width: 300 };
  close(hud.geometryFor(1000, WIDTHS, shifted).center, 0.8);
  close(hud.geometryFor(700, WIDTHS, shifted).center, 542 / 700);
  close(hud.geometryFor(1000, WIDTHS, shifted).center, 0.8);
});

test('drag threshold is strict 5px and edge strips are 6px', () => {
  assert.equal(hud.DRAG_THRESHOLD, 5);
  assert.equal(hud.exceedsDragThreshold(0, 0), false);
  assert.equal(hud.exceedsDragThreshold(5, 0), false);
  assert.equal(hud.exceedsDragThreshold(-5, 0), false);
  assert.equal(hud.exceedsDragThreshold(0, 5), false);
  assert.equal(hud.exceedsDragThreshold(0, -5), false);
  assert.equal(hud.exceedsDragThreshold(4, 4), false);
  assert.equal(hud.exceedsDragThreshold(5.01, 0), true);
  assert.equal(hud.exceedsDragThreshold(-6, 0), true);
  assert.equal(hud.exceedsDragThreshold(0, 6), true);
  assert.equal(hud.exceedsDragThreshold(0, -6), true);
  assert.equal(hud.exceedsDragThreshold(NaN, 0), false);
  assert.equal(hud.exceedsDragThreshold(8, 0, 7), true);

  assert.equal(hud.HUD_EDGE, 6);
  assert.equal(hud.edgeForLocalX(0, 400), 'left');
  assert.equal(hud.edgeForLocalX(5.99, 400), 'left');
  assert.equal(hud.edgeForLocalX(6, 400), null);
  assert.equal(hud.edgeForLocalX(200, 400), null);
  assert.equal(hud.edgeForLocalX(394, 400), 'right');
  assert.equal(hud.edgeForLocalX(399.9, 400), 'right');
  assert.equal(hud.edgeForLocalX(-1, 400), null);
  assert.equal(hud.edgeForLocalX(401, 400), null);
});

test('invalid geometry inputs are rejected without throwing', () => {
  assert.equal(hud.geometryFor(0, WIDTHS, hud.defaultLayout()), null);
  assert.equal(hud.geometryFor(-100, WIDTHS, hud.defaultLayout()), null);
  assert.equal(hud.geometryFor(NaN, WIDTHS, hud.defaultLayout()), null);
  assert.equal(hud.geometryFor(1000, [], hud.defaultLayout()), null);
  assert.equal(hud.geometryFor(1000, WIDTHS.slice(0, 8), hud.defaultLayout()), null);
  assert.equal(hud.geometryFor(1000, WIDTHS.map(() => NaN), hud.defaultLayout()), null);
  // Bad stored preferences fall back to defaults in geometry too.
  assert.deepEqual(hud.geometryFor(1200, WIDTHS, { center: 99, width: -1 }), hud.geometryFor(1200, WIDTHS, hud.defaultLayout()));
  assert.equal(hud.resizeLayout(1000, 300, 300, 'top', 400, 0, MIN), null);
  assert.equal(hud.resizeLayout(0, 300, 300, 'left', 400, 0, MIN), null);
  assert.equal(hud.resizeLayout(1000, 300, 300, 'left', 400, 0, 0), null);
  assert.deepEqual(hud.moveLayout(0, 300, { center: 0.25, width: 500 }, 400, 0), { center: 0.25, width: 500 });
});
