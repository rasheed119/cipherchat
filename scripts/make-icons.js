// Renders the PNG app icons (same design as client/icons/icon.svg) with no dependencies.
import { deflateSync } from 'node:zlib';
import { writeFileSync } from 'node:fs';

const ACCENT = [0x5b, 0x5b, 0xf0];
const WHITE = [255, 255, 255];

const roundRect = (x, y, x0, y0, w, h, r) => {
  const cx = Math.max(x0 + r, Math.min(x, x0 + w - r));
  const cy = Math.max(y0 + r, Math.min(y, y0 + h - r));
  return (x - cx) ** 2 + (y - cy) ** 2 <= r * r && x >= x0 && x <= x0 + w && y >= y0 && y <= y0 + h;
};

// Colour at a point in the 512x512 design space; null = transparent.
function sample(x, y, { maskable, badge }) {
  if (badge) {
    // Notification badge: white lock on transparent (Android tints it).
    const c = sample(x, y, { maskable: true });
    return c === WHITE ? WHITE : null;
  }
  if (!maskable && !roundRect(x, y, 0, 0, 512, 512, 112)) return null;
  // Lock (scaled toward the centre for the maskable safe zone).
  const s = maskable ? 0.72 : 1;
  const lx = 256 + (x - 256) / s, ly = 256 + (y - 256) / s;
  const inKeyhole = (lx - 256) ** 2 + (ly - 300) ** 2 <= 22 * 22 || roundRect(lx, ly, 245, 300, 22, 50, 11);
  if (roundRect(lx, ly, 136, 224, 240, 176, 32)) return inKeyhole ? ACCENT : WHITE;
  const d = Math.hypot(lx - 256, ly - 184);
  const onArc = ly <= 184 && Math.abs(d - 80) <= 18;
  const onLegs = ly > 184 && ly <= 232 && (Math.abs(lx - 176) <= 18 || Math.abs(lx - 336) <= 18);
  if (onArc || onLegs) return WHITE;
  return ACCENT;
}

function render(size, opts) {
  const ss = 4, raw = Buffer.alloc(size * (size * 4 + 1));
  for (let py = 0; py < size; py++) {
    raw[py * (size * 4 + 1)] = 0;
    for (let px = 0; px < size; px++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < ss; sy++) for (let sx = 0; sx < ss; sx++) {
        const c = sample(((px + (sx + 0.5) / ss) / size) * 512, ((py + (sy + 0.5) / ss) / size) * 512, opts);
        if (c) { r += c[0]; g += c[1]; b += c[2]; a++; }
      }
      const o = py * (size * 4 + 1) + 1 + px * 4;
      raw[o] = a ? r / a : 0; raw[o + 1] = a ? g / a : 0; raw[o + 2] = a ? b / a : 0;
      raw[o + 3] = Math.round((a / (ss * ss)) * 255);
    }
  }
  return png(size, raw);
}

function png(size, raw) {
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (buf) => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type), data]);
    const c = Buffer.alloc(4); c.writeUInt32BE(crc(td));
    return Buffer.concat([len, td, c]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0)),
  ]);
}

const out = new URL('../client/icons/', import.meta.url);
writeFileSync(new URL('icon-192.png', out), render(192, { maskable: false }));
writeFileSync(new URL('icon-512.png', out), render(512, { maskable: false }));
writeFileSync(new URL('icon-maskable-512.png', out), render(512, { maskable: true }));
writeFileSync(new URL('badge-96.png', out), render(96, { badge: true }));
console.log('icons written');
