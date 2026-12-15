/* Pure-JS SVG QR Code generator (Byte mode, EC Level L, Versions 1-6, zero external dependencies). */
"use strict";

(function () {
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  for (let i = 0, x = 1; i < 255; i++) {
    EXP[i] = x;
    EXP[i + 255] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 256) x ^= 0x11d;
  }
  function gfMul(a, b) {
    return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
  }
  function rsGenPoly(deg) {
    let p = [1];
    for (let i = 0; i < deg; i++) {
      const next = new Array(p.length + 1).fill(0);
      for (let j = 0; j < p.length; j++) {
        next[j] ^= p[j];
        next[j + 1] ^= gfMul(p[j], EXP[i]);
      }
      p = next;
    }
    return p;
  }
  function rsEncode(data, ecCount) {
    const gen = rsGenPoly(ecCount);
    const res = new Uint8Array(data.length + ecCount);
    res.set(data);
    for (let i = 0; i < data.length; i++) {
      const factor = res[i];
      if (factor !== 0) {
        for (let j = 0; j < gen.length; j++) res[i + j] ^= gfMul(gen[j], factor);
      }
    }
    return res.slice(data.length);
  }

  // [version, dataBytes, ecBytesPerBlock, numBlocks, alignCenter]
  const VERSIONS = [
    [1, 19, 7, 1, 0],
    [2, 34, 10, 1, 18],
    [3, 55, 15, 1, 22],
    [4, 80, 20, 1, 26],
    [5, 108, 26, 1, 30],
    [6, 136, 18, 2, 34],
  ];

  function encodeMatrix(text) {
    const bytes = new TextEncoder().encode(text);
    const spec = VERSIONS.find((v) => bytes.length <= v[1] - 2) || VERSIONS[VERSIONS.length - 1];
    const [ver, totalData, ecPerBlock, blocks, alignPos] = spec;
    const size = 17 + ver * 4;
    const maxBytes = Math.min(bytes.length, totalData - 2);
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
    };
    pushBits(4, 4); // Byte mode
    pushBits(maxBytes, 8);
    for (let i = 0; i < maxBytes; i++) pushBits(bytes[i], 8);
    pushBits(0, Math.min(4, totalData * 8 - bits.length));
    while (bits.length % 8 !== 0) bits.push(0);
    const pad = [0xec, 0x11];
    let pIdx = 0;
    while (bits.length < totalData * 8) {
      pushBits(pad[pIdx % 2], 8);
      pIdx++;
    }
    const dataBytes = new Uint8Array(totalData);
    for (let i = 0; i < totalData; i++) {
      let b = 0;
      for (let k = 0; k < 8; k++) b = (b << 1) | bits[i * 8 + k];
      dataBytes[i] = b;
    }

    const blkLen = Math.floor(totalData / blocks);
    const dataBlocks = [];
    const ecBlocks = [];
    for (let i = 0; i < blocks; i++) {
      const slice = dataBytes.slice(i * blkLen, (i + 1) * blkLen);
      dataBlocks.push(slice);
      ecBlocks.push(rsEncode(slice, ecPerBlock));
    }
    const codewords = [];
    for (let i = 0; i < blkLen; i++) for (let b = 0; b < blocks; b++) codewords.push(dataBlocks[b][i]);
    for (let i = 0; i < ecPerBlock; i++) for (let b = 0; b < blocks; b++) codewords.push(ecBlocks[b][i]);

    const mat = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
    const reserved = Array.from({ length: size }, () => new Uint8Array(size));

    const setFinder = (r0, c0) => {
      for (let r = -1; r <= 7; r++) {
        for (let c = -1; c <= 7; c++) {
          const rr = r0 + r, cc = c0 + c;
          if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
          const dark = (r >= 0 && r <= 6 && (c === 0 || c === 6)) ||
            (c >= 0 && c <= 6 && (r === 0 || r === 6)) ||
            (r >= 2 && r <= 4 && c >= 2 && c <= 4);
          mat[rr][cc] = dark ? 1 : 0;
          reserved[rr][cc] = 1;
        }
      }
    };
    setFinder(0, 0);
    setFinder(0, size - 7);
    setFinder(size - 7, 0);

    if (alignPos > 0) {
      for (let r = -2; r <= 2; r++) {
        for (let c = -2; c <= 2; c++) {
          const dark = Math.max(Math.abs(r), Math.abs(c)) !== 1;
          mat[alignPos + r][alignPos + c] = dark ? 1 : 0;
          reserved[alignPos + r][alignPos + c] = 1;
        }
      }
    }
    for (let i = 8; i < size - 8; i++) {
      mat[6][i] = i % 2 === 0 ? 1 : 0;
      mat[i][6] = i % 2 === 0 ? 1 : 0;
      reserved[6][i] = 1;
      reserved[i][6] = 1;
    }
    mat[size - 8][8] = 1;
    reserved[size - 8][8] = 1;

    // Format info mask 0, EC level L (bits = 0x77c4)
    const fmt = 0x77c4;
    for (let i = 0; i < 15; i++) {
      const bit = (fmt >> (14 - i)) & 1;
      const r1 = i < 6 ? i : i < 8 ? i + 1 : size - 15 + i;
      const c1 = i < 8 ? 8 : i < 9 ? 7 : 14 - i;
      mat[i < 8 ? 8 : r1][i < 8 ? (i < 6 ? i : i + 1) : 8] = bit;
      reserved[i < 8 ? 8 : r1][i < 8 ? (i < 6 ? i : i + 1) : 8] = 1;
      mat[i < 7 ? size - 1 - i : 8][i < 7 ? 8 : size - 15 + i] = bit;
      reserved[i < 7 ? size - 1 - i : 8][i < 7 ? 8 : size - 15 + i] = 1;
      void c1;
    }

    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    let dir = -1;
    for (let col = size - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      for (let step = 0; step < size; step++) {
        const r = dir === -1 ? size - 1 - step : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = col - dx;
          if (reserved[r][c]) continue;
          const b = bitIdx < totalBits ? (codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1 : 0;
          bitIdx++;
          mat[r][c] = ((r + c) % 2 === 0) ? (b ^ 1) : b;
        }
      }
      dir = -dir;
    }
    return mat;
  }

  function renderSvg(text, px) {
    const sizePx = px || 180;
    const mat = encodeMatrix(String(text || ""));
    const n = mat.length;
    const pad = 2;
    const view = n + pad * 2;
    let paths = "";
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (mat[r][c] === 1) paths += "M" + (c + pad) + "," + (r + pad) + "h1v1h-1z";
      }
    }
    return '<svg xmlns="http://www.w3.org/2000/svg" width="' + sizePx + '" height="' + sizePx + '" viewBox="0 0 ' + view + " " + view + '" shape-rendering="crispEdges">' +
      '<rect width="' + view + '" height="' + view + '" fill="#ffffff" rx="1"/>' +
      '<path d="' + paths + '" fill="#0b1116"/>' +
      "</svg>";
  }

  window.TmQr = { renderSvg: renderSvg };
})();
