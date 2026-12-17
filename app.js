/**
 * Privacy Redactor — 100% Local Canvas Redaction Engine & EXIF/Metadata Inspector
 * Zero external dependencies · Zero network uploads · Full native-resolution exports
 */
(function () {
  'use strict';

  const MAX_HISTORY = 100;
  const MIN_REGION_PX = 8;

  const BACKDROPS = {
    stone: { type: 'gradient', stops: ['#EAE3D7', '#D6CCC0'] },
    obsidian: { type: 'gradient', stops: ['#27272A', '#09090B'] },
    sunset: { type: 'gradient', stops: ['#FDE68A', '#FCA5A5'] },
    mint: { type: 'gradient', stops: ['#D1FAE5', '#A7F3D0'] },
    white: { type: 'solid', color: '#FFFFFF' },
    transparent: { type: 'transparent' },
  };

  // ---------- EXIF / Metadata Binary Scanner ----------
  function inspectImageMetadata(arrayBuffer, mimeType, fileName) {
    const view = new DataView(arrayBuffer);
    const findings = [];
    let hasExif = false;
    let hasGps = false;

    // JPEG marker inspection (SOI = 0xFFD8)
    if (view.byteLength >= 4 && view.getUint16(0) === 0xffd8) {
      let offset = 2;
      while (offset + 4 <= view.byteLength) {
        const marker = view.getUint16(offset);
        offset += 2;
        if (marker === 0xffda || marker === 0xffd9) break; // SOS / EOI
        if ((marker & 0xff00) !== 0xff00) break;
        const segLen = view.getUint16(offset);
        if (segLen < 2 || offset + segLen > view.byteLength) break;

        if (marker === 0xffe1) {
          const header = readAscii(view, offset + 2, Math.min(29, segLen - 2));
          if (header.startsWith('Exif\0\0')) {
            hasExif = true;
            findings.push('JPEG APP1: EXIF camera & timestamp block detected');
            const parsed = parseBasicExifTiff(view, offset + 8, segLen - 8);
            if (parsed.hasGps) {
              hasGps = true;
              findings.push('GPS IFD pointer (0x8825) present — location metadata detected');
            }
            if (parsed.make || parsed.model) {
              findings.push(`Device tag: ${[parsed.make, parsed.model].filter(Boolean).join(' ')}`);
            }
            if (parsed.software) {
              findings.push(`Software tag: ${parsed.software}`);
            }
          } else if (header.includes('http://ns.adobe.com/xap/')) {
            hasExif = true;
            findings.push('JPEG APP1: Adobe XMP metadata packet detected');
          }
        } else if (marker === 0xffe2) {
          const hdr = readAscii(view, offset + 2, Math.min(12, segLen - 2));
          if (hdr.startsWith('ICC_PROFILE')) {
            findings.push('JPEG APP2: Embedded ICC color profile');
          }
        } else if (marker === 0xffed) {
          hasExif = true;
          findings.push('JPEG APP13: IPTC / Photoshop metadata detected');
        } else if (marker === 0xfffe) {
          hasExif = true;
          findings.push('JPEG COM: Embedded text comment marker');
        }

        offset += segLen;
      }
    }

    // PNG ancillary chunk inspection (signature 89 50 4E 47 0D 0A 1A 0A)
    if (
      view.byteLength >= 16 &&
      view.getUint32(0) === 0x89504e47 &&
      view.getUint32(4) === 0x0d0a1a0a
    ) {
      let offset = 8;
      let textChunks = 0;
      while (offset + 12 <= view.byteLength) {
        const len = view.getUint32(offset);
        const type = readAscii(view, offset + 4, 4);
        if (type === 'eXIf') {
          hasExif = true;
          findings.push('PNG eXIf chunk detected');
        } else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
          textChunks++;
        } else if (type === 'IEND') {
          break;
        }
        offset += 12 + len;
      }
      if (textChunks > 0) {
        hasExif = true;
        findings.push(`PNG ancillary text chunks (${textChunks}× tEXt/iTXt/zTXt) detected`);
      }
    }

    return {
      fileName: fileName || 'pasted-image.png',
      mimeType: mimeType || 'image/png',
      byteLength: arrayBuffer.byteLength,
      hasExif,
      hasGps,
      findings,
    };
  }

  function readAscii(view, start, length) {
    let out = '';
    const end = Math.min(view.byteLength, start + length);
    for (let i = start; i < end; i++) {
      out += String.fromCharCode(view.getUint8(i));
    }
    return out;
  }

  function parseBasicExifTiff(view, tiffStart, maxLen) {
    const res = { hasGps: false, make: '', model: '', software: '' };
    if (tiffStart + 8 > view.byteLength || maxLen < 8) return res;
    const byteOrder = view.getUint16(tiffStart);
    const littleEndian = byteOrder === 0x4949;
    if (!littleEndian && byteOrder !== 0x4d4d) return res;
    if (view.getUint16(tiffStart + 2, littleEndian) !== 42) return res;

    const ifdOffset = view.getUint32(tiffStart + 4, littleEndian);
    const ifdPos = tiffStart + ifdOffset;
    if (ifdPos + 2 > view.byteLength) return res;
    const entries = view.getUint16(ifdPos, littleEndian);

    for (let i = 0; i < entries; i++) {
      const entryPos = ifdPos + 2 + i * 12;
      if (entryPos + 12 > view.byteLength) break;
      const tag = view.getUint16(entryPos, littleEndian);
      const type = view.getUint16(entryPos + 2, littleEndian);
      const count = view.getUint32(entryPos + 4, littleEndian);

      if (tag === 0x8825) {
        res.hasGps = true;
      } else if (type === 2 && count > 1 && count < 120 && (tag === 0x010f || tag === 0x0110 || tag === 0x0131)) {
        const valOff = count <= 4 ? entryPos + 8 : tiffStart + view.getUint32(entryPos + 8, littleEndian);
        if (valOff >= 0 && valOff + count <= view.byteLength) {
          const str = readAscii(view, valOff, count - 1).replace(/\0/g, '').trim();
          if (tag === 0x010f) res.make = str;
          if (tag === 0x0110) res.model = str;
          if (tag === 0x0131) res.software = str;
        }
      }
    }
    return res;
  }

  // ---------- Procedural Realistic Demo SaaS Screenshot ----------
  function createDemoScreenshotCanvas() {
    const W = 1360;
    const H = 860;
    const c = document.createElement('canvas');
    c.width = W;
    c.height = H;
    const ctx = c.getContext('2d');

    // App background
    ctx.fillStyle = '#0F1115';
    ctx.fillRect(0, 0, W, H);

    // Top Browser/App Chrome
    ctx.fillStyle = '#161920';
    ctx.fillRect(0, 0, W, 52);
    ctx.fillStyle = '#242936';
    ctx.fillRect(0, 51, W, 1);

    // Window dots
    ['#EF4444', '#F59E0B', '#22C55E'].forEach((col, i) => {
      ctx.fillStyle = col;
      ctx.beginPath();
      ctx.arc(26 + i * 18, 26, 5.5, 0, Math.PI * 2);
      ctx.fill();
    });

    // URL pill
    roundRect(ctx, 290, 12, 780, 28, 6, '#0C0E12', '#2B3140');
    ctx.fillStyle = '#22C55E';
    ctx.font = '600 12px ui-monospace, Menlo, monospace';
    ctx.fillText('🔒  https://console.acme-cloud.internal/org/prod-us-east/billing-keys', 310, 30);

    // Left Sidebar
    ctx.fillStyle = '#13161C';
    ctx.fillRect(0, 52, 232, H - 52);
    ctx.fillStyle = '#232834';
    ctx.fillRect(231, 52, 1, H - 52);

    ctx.fillStyle = '#F8FAFC';
    ctx.font = '800 17px system-ui, sans-serif';
    ctx.fillText('ACME CLOUD', 26, 94);
    ctx.fillStyle = '#64748B';
    ctx.font = '600 11px ui-monospace, monospace';
    ctx.fillText('PROD · US-EAST-1', 26, 114);

    const navItems = ['Overview', 'Deployments', 'API & Secrets', 'Billing & Payouts', 'Team Access', 'Audit Logs'];
    navItems.forEach((label, idx) => {
      const y = 152 + idx * 42;
      if (idx === 2) {
        roundRect(ctx, 14, y - 22, 202, 34, 6, '#1E2534', '#334155');
        ctx.fillStyle = '#F8FAFC';
      } else {
        ctx.fillStyle = '#94A3B8';
      }
      ctx.font = '600 14px system-ui, sans-serif';
      ctx.fillText(label, 28, y);
    });

    // Account profile pill at sidebar bottom (PII target!)
    roundRect(ctx, 16, H - 84, 198, 60, 8, '#181C24', '#293040');
    ctx.fillStyle = '#3B82F6';
    ctx.beginPath();
    ctx.arc(42, H - 54, 15, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = '#FFFFFF';
    ctx.font = '700 12px system-ui, sans-serif';
    ctx.fillText('EV', 34, H - 50);
    ctx.fillStyle = '#F1F5F9';
    ctx.font = '700 13px system-ui, sans-serif';
    ctx.fillText('Elena Vance', 66, H - 58);
    ctx.fillStyle = '#94A3B8';
    ctx.font = '500 11px ui-monospace, monospace';
    ctx.fillText('elena@acme-corp.io', 66, H - 41);

    // Main Content Header
    ctx.fillStyle = '#F8FAFC';
    ctx.font = '800 24px system-ui, sans-serif';
    ctx.fillText('Production Credentials & Billing Snapshot', 274, 102);
    ctx.fillStyle = '#94A3B8';
    ctx.font = '400 14px system-ui, sans-serif';
    ctx.fillText('Sensitive keys and account details below — try redacting them before sharing this screenshot!', 274, 128);

    // KPI Cards Row (sensitive balance + card)
    const cards = [
      { label: 'AVAILABLE PAYOUT BALANCE', value: '$142,890.50', sub: 'ACH Routing •••• 9918', accent: '#34D399' },
      { label: 'PRIMARY BILLING CARD', value: '4532  8910  2241  4242', sub: 'EXP 09/28 · CVV 842', accent: '#F59E0B' },
      { label: 'ACTIVE ADMIN SESSION IP', value: '198.51.100.42', sub: 'San Francisco, CA · MFA OK', accent: '#60A5FA' },
    ];
    cards.forEach((card, i) => {
      const x = 274 + i * 352;
      roundRect(ctx, x, 154, 332, 110, 10, '#161A22', '#262D3B');
      ctx.fillStyle = '#94A3B8';
      ctx.font = '700 11px ui-monospace, monospace';
      ctx.fillText(card.label, x + 20, 182);
      ctx.fillStyle = card.accent;
      ctx.font = '700 21px ui-monospace, monospace';
      ctx.fillText(card.value, x + 20, 218);
      ctx.fillStyle = '#64748B';
      ctx.font = '500 12px ui-monospace, monospace';
      ctx.fillText(card.sub, x + 20, 244);
    });

    // API Keys Table Card
    roundRect(ctx, 274, 290, 1036, 250, 10, '#161A22', '#262D3B');
    ctx.fillStyle = '#F8FAFC';
    ctx.font = '700 15px system-ui, sans-serif';
    ctx.fillText('Active Production API Secrets', 298, 326);
    roundRect(ctx, 1182, 304, 108, 28, 6, '#3F1D24', '#7F1D1D');
    ctx.fillStyle = '#FCA5A5';
    ctx.font = '700 11px ui-monospace, monospace';
    ctx.fillText('LIVE MODE', 1205, 322);

    const rows = [
      ['PAYMENT_SECRET_KEY', 'demo_key_51Nx92kLmPqR7vT4wXyZ0987654321AbCdEf', 'Owner: elena.vance@acme-corp.io'],
      ['CLOUD_SECRET_ACCESS', 'demo_aws_K7MDENG_bPxRfiCYEXAMPLEKEY0000', 'Role: prod-deploy-admin'],
      ['WEBHOOK_SIGNING_KEY', 'demo_hook_8f4c12a9e03b7d6510fa29c8b4e7d190f2a1', 'Endpoint: /api/v2/stripe-hook'],
      ['DATABASE_PASSWORD', 'pg_prod_9#Kp2!vR8xQ4mL7zW1', 'Host: db-primary-01.internal'],
    ];

    rows.forEach((row, idx) => {
      const y = 376 + idx * 42;
      ctx.fillStyle = '#212734';
      ctx.fillRect(298, y - 24, 988, 1);
      ctx.fillStyle = '#94A3B8';
      ctx.font = '700 12px ui-monospace, monospace';
      ctx.fillText(row[0], 298, y);
      ctx.fillStyle = '#F8FAFC';
      ctx.font = '600 13px ui-monospace, monospace';
      ctx.fillText(row[1], 496, y);
      ctx.fillStyle = '#64748B';
      ctx.font = '500 12px ui-monospace, monospace';
      ctx.fillText(row[2], 990, y);
    });

    // Terminal / Error Log Card at bottom
    roundRect(ctx, 274, 566, 1036, 250, 10, '#0B0D11', '#262D3B');
    ctx.fillStyle = '#161A22';
    ctx.fillRect(275, 567, 1034, 34);
    ctx.fillStyle = '#94A3B8';
    ctx.font = '700 11.5px ui-monospace, monospace';
    ctx.fillText('TERMINAL // deploy-worker-04 — ssh ops@198.51.100.42', 296, 588);

    const logLines = [
      { c: '#64748B', t: '[14:22:01] Starting release v4.18.2 for tenant acme-enterprise-prod' },
      { c: '#34D399', t: '[14:22:02] Connected postgres://deploy:pg_prod_9#Kp2!vR8xQ4mL7zW1@10.0.4.19:5432/app' },
      { c: '#F87171', t: '[14:22:04] ERROR 502 Bad Gateway: upstream webhook timeout (customer_id=cus_Q9mK2Lp881)' },
      { c: '#FBBF24', t: '[14:22:04] Alert dispatched to on-call: +1 (415) 555-0194 / pager-elena@acme-corp.io' },
      { c: '#94A3B8', t: '[14:22:05] Retrying job #88412 in 5000ms... (attach screenshot to GitHub issue #419)' },
    ];
    logLines.forEach((line, idx) => {
      ctx.fillStyle = line.c;
      ctx.font = '500 13px ui-monospace, monospace';
      ctx.fillText(line.t, 296, 636 + idx * 34);
    });

    return c;
  }

  function roundRect(ctx, x, y, w, h, r, fill, stroke) {
    ctx.beginPath();
    ctx.roundRect(x, y, w, h, r);
    if (fill) {
      ctx.fillStyle = fill;
      ctx.fill();
    }
    if (stroke) {
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 1;
      ctx.stroke();
    }
  }

  // ---------- Pure JS Box Blur Fallback ----------
  function fallbackBoxBlur(imageData, radius) {
    const { data, width, height } = imageData;
    const r = Math.max(1, Math.min(24, Math.round(radius / 2)));
    const tmp = new Uint8ClampedArray(data.length);

    for (let pass = 0; pass < 2; pass++) {
      // Horizontal
      for (let y = 0; y < height; y++) {
        for (let x = 0; x < width; x++) {
          let sr = 0, sg = 0, sb = 0, sa = 0, count = 0;
          for (let dx = -r; dx <= r; dx++) {
            const nx = Math.max(0, Math.min(width - 1, x + dx));
            const i = (y * width + nx) * 4;
            sr += data[i]; sg += data[i + 1]; sb += data[i + 2]; sa += data[i + 3];
            count++;
          }
          const o = (y * width + x) * 4;
          tmp[o] = sr / count; tmp[o + 1] = sg / count; tmp[o + 2] = sb / count; tmp[o + 3] = sa / count;
        }
      }
      // Vertical
      for (let x = 0; x < width; x++) {
        for (let y = 0; y < height; y++) {
          let sr = 0, sg = 0, sb = 0, sa = 0, count = 0;
          for (let dy = -r; dy <= r; dy++) {
            const ny = Math.max(0, Math.min(height - 1, y + dy));
            const i = (ny * width + x) * 4;
            sr += tmp[i]; sg += tmp[i + 1]; sb += tmp[i + 2]; sa += tmp[i + 3];
            count++;
          }
          const o = (y * width + x) * 4;
          data[o] = sr / count; data[o + 1] = sg / count; data[o + 2] = sb / count; data[o + 3] = sa / count;
        }
      }
    }
    return imageData;
  }

  // ---------- DOM References ----------
  const $ = (id) => document.getElementById(id);

  const els = {
    fileInput: $('fileInput'),
    fileInputHero: $('fileInputHero'),
    btnDemoTop: $('btnDemoTop'),
    btnDemoHero: $('btnDemoHero'),
    btnUndo: $('btnUndo'),
    btnRedo: $('btnRedo'),
    btnPeek: $('btnPeek'),
    btnClearRegions: $('btnClearRegions'),
    btnTheme: $('btnTheme'),

    optBlackout: $('optBlackout'),
    optPixelate: $('optPixelate'),
    optBlur: $('optBlur'),
    optHighlight: $('optHighlight'),
    inpBlackoutColor: $('inpBlackoutColor'),
    chkBlackoutStamp: $('chkBlackoutStamp'),
    rngPixelSize: $('rngPixelSize'),
    lblPixelSize: $('lblPixelSize'),
    rngBlurRadius: $('rngBlurRadius'),
    lblBlurRadius: $('lblBlurRadius'),
    inpCalloutColor: $('inpCalloutColor'),
    rngStrokeWidth: $('rngStrokeWidth'),
    lblStrokeWidth: $('lblStrokeWidth'),
    chkCalloutTint: $('chkCalloutTint'),

    selectedPanel: $('selectedPanel'),
    selectedCoords: $('selectedCoords'),
    selectedModePills: $('selectedModePills'),
    btnDeleteSelected: $('btnDeleteSelected'),
    regionCountBadge: $('regionCountBadge'),
    regionList: $('regionList'),

    workbench: $('workbench'),
    emptyDrop: $('emptyDrop'),
    canvasContainer: $('canvasContainer'),
    editorCanvas: $('editorCanvas'),
    peekBanner: $('peekBanner'),
    canvasStatusBar: $('canvasStatusBar'),
    statusFileName: $('statusFileName'),
    statusDimensions: $('statusDimensions'),
    statusCursor: $('statusCursor'),

    exifBadge: $('exifBadge'),
    exifSummary: $('exifSummary'),
    exifDetails: $('exifDetails'),

    chkPolish: $('chkPolish'),
    polishControls: $('polishControls'),
    rngPolishPad: $('rngPolishPad'),
    lblPolishPad: $('lblPolishPad'),
    rngPolishRadius: $('rngPolishRadius'),
    lblPolishRadius: $('lblPolishRadius'),
    chkWindowDots: $('chkWindowDots'),
    backdropGrid: $('backdropGrid'),

    exportResLabel: $('exportResLabel'),
    formatSegmented: $('formatSegmented'),
    qualityWrap: $('qualityWrap'),
    rngQuality: $('rngQuality'),
    lblQuality: $('lblQuality'),
    btnDownload: $('btnDownload'),
    btnCopyClipboard: $('btnCopyClipboard'),
    toast: $('toast'),
  };

  // ---------- Application State ----------
  const state = {
    sourceCanvas: null, // Native-resolution clean bitmap of loaded image
    sourceMeta: null,
    fileName: 'screenshot.png',
    activeTool: 'blackout',
    toolConfig: {
      blackoutColor: '#0B0B0D',
      blackoutStamp: false,
      pixelSize: 18,
      blurRadius: 18,
      calloutColor: '#DC2626',
      strokeWidth: 4,
      calloutTint: true,
    },
    polish: {
      enabled: false,
      padding: 48,
      radius: 14,
      windowDots: true,
      backdrop: 'stone',
    },
    exportFmt: 'image/png',
    exportQuality: 0.92,

    regions: [], // { id, mode, x, y, w, h, color, stamp, pixelSize, blurRadius, strokeWidth, tint }
    selectedId: null,
    nextRegionId: 1,
    history: [],
    historyIdx: -1,
    peekOriginal: false,

    // Pointer interaction state
    drag: null, // { type: 'draw'|'move'|'resize', handle?, startX, startY, origRect?, draft? }
  };

  // ---------- Toast ----------
  let toastTimer = null;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.add('hidden'), 2400);
  }

  // ---------- History (Undo / Redo) ----------
  function cloneRegions(list) {
    return list.map((r) => ({ ...r }));
  }

  function pushHistory() {
    state.history = state.history.slice(0, state.historyIdx + 1);
    state.history.push(cloneRegions(state.regions));
    if (state.history.length > MAX_HISTORY) {
      state.history.shift();
    }
    state.historyIdx = state.history.length - 1;
    updateHistoryButtons();
  }

  function undo() {
    if (state.historyIdx <= 0) return;
    state.historyIdx--;
    state.regions = cloneRegions(state.history[state.historyIdx]);
    if (!state.regions.some((r) => r.id === state.selectedId)) {
      state.selectedId = null;
    }
    updateHistoryButtons();
    syncSelectionUI();
    renderCanvas();
  }

  function redo() {
    if (state.historyIdx >= state.history.length - 1) return;
    state.historyIdx++;
    state.regions = cloneRegions(state.history[state.historyIdx]);
    if (!state.regions.some((r) => r.id === state.selectedId)) {
      state.selectedId = null;
    }
    updateHistoryButtons();
    syncSelectionUI();
    renderCanvas();
  }

  function updateHistoryButtons() {
    const hasImg = Boolean(state.sourceCanvas);
    els.btnUndo.disabled = !hasImg || state.historyIdx <= 0;
    els.btnRedo.disabled = !hasImg || state.historyIdx >= state.history.length - 1;
    els.btnClearRegions.disabled = !hasImg || state.regions.length === 0;
    els.btnPeek.disabled = !hasImg;
    els.btnDownload.disabled = !hasImg;
    els.btnCopyClipboard.disabled = !hasImg;
  }

  // ---------- Layout Geometry Helpers ----------
  function getCompositeMetrics() {
    if (!state.sourceCanvas) return null;
    const imgW = state.sourceCanvas.width;
    const imgH = state.sourceCanvas.height;
    if (!state.polish.enabled) {
      return {
        canvasW: imgW,
        canvasH: imgH,
        imgX: 0,
        imgY: 0,
        imgW,
        imgH,
        titleH: 0,
        radius: 0,
      };
    }
    const scaleFactor = Math.max(0.75, Math.min(2.2, imgW / 1000));
    const pad = Math.round(state.polish.padding * scaleFactor);
    const titleH = state.polish.windowDots ? Math.round(36 * scaleFactor) : 0;
    const radius = Math.round(state.polish.radius * scaleFactor);
    return {
      canvasW: imgW + pad * 2,
      canvasH: imgH + pad * 2 + titleH,
      imgX: pad,
      imgY: pad + titleH,
      imgW,
      imgH,
      titleH,
      radius,
      pad,
      scaleFactor,
    };
  }

  // ---------- Core Redaction Renderer (Preview + Full-Res Export) ----------
  function renderComposite(targetCanvas, opts) {
    const metrics = getCompositeMetrics();
    if (!metrics) return;

    const includeOverlay = Boolean(opts && opts.includeOverlay);
    const peek = Boolean(opts && opts.peekOriginal);

    if (targetCanvas.width !== metrics.canvasW || targetCanvas.height !== metrics.canvasH) {
      targetCanvas.width = metrics.canvasW;
      targetCanvas.height = metrics.canvasH;
    }
    const ctx = targetCanvas.getContext('2d');
    ctx.clearRect(0, 0, metrics.canvasW, metrics.canvasH);

    // 1. Optional Presentation Backdrop + Frame
    if (state.polish.enabled) {
      const bd = BACKDROPS[state.polish.backdrop] || BACKDROPS.stone;
      if (bd.type === 'gradient') {
        const grad = ctx.createLinearGradient(0, 0, metrics.canvasW, metrics.canvasH);
        grad.addColorStop(0, bd.stops[0]);
        grad.addColorStop(1, bd.stops[1]);
        ctx.fillStyle = grad;
        ctx.fillRect(0, 0, metrics.canvasW, metrics.canvasH);
      } else if (bd.type === 'solid') {
        ctx.fillStyle = bd.color;
        ctx.fillRect(0, 0, metrics.canvasW, metrics.canvasH);
      }

      const frameX = metrics.pad;
      const frameY = metrics.pad;
      const frameW = metrics.imgW;
      const frameH = metrics.imgH + metrics.titleH;

      // Soft studio drop shadow
      ctx.save();
      ctx.shadowColor = 'rgba(0, 0, 0, 0.28)';
      ctx.shadowBlur = Math.round(34 * metrics.scaleFactor);
      ctx.shadowOffsetY = Math.round(14 * metrics.scaleFactor);
      ctx.fillStyle = '#18181B';
      ctx.beginPath();
      ctx.roundRect(frameX, frameY, frameW, frameH, metrics.radius);
      ctx.fill();
      ctx.restore();

      // Clip everything inside rounded presentation window
      ctx.save();
      ctx.beginPath();
      ctx.roundRect(frameX, frameY, frameW, frameH, metrics.radius);
      ctx.clip();

      if (metrics.titleH > 0) {
        const isDarkFrame = state.polish.backdrop === 'obsidian';
        ctx.fillStyle = isDarkFrame ? '#1F2024' : '#F4F2EE';
        ctx.fillRect(frameX, frameY, frameW, metrics.titleH);
        ctx.fillStyle = isDarkFrame ? '#2E3038' : '#E2DDD5';
        ctx.fillRect(frameX, frameY + metrics.titleH - 1, frameW, 1);

        const dotR = Math.max(4, Math.round(5.5 * metrics.scaleFactor));
        const dotY = frameY + metrics.titleH / 2;
        const startX = frameX + Math.round(18 * metrics.scaleFactor);
        const gap = Math.round(18 * metrics.scaleFactor);
        ['#EF4444', '#F59E0B', '#22C55E'].forEach((col, i) => {
          ctx.fillStyle = col;
          ctx.beginPath();
          ctx.arc(startX + i * gap, dotY, dotR, 0, Math.PI * 2);
          ctx.fill();
        });

        ctx.fillStyle = isDarkFrame ? '#A1A1AA' : '#78716C';
        ctx.font = `600 ${Math.round(11.5 * metrics.scaleFactor)}px ui-monospace, Menlo, monospace`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(state.fileName, frameX + frameW / 2, dotY);
        ctx.textAlign = 'start';
        ctx.textBaseline = 'alphabetic';
      }
    }

    // 2. Draw Original Source Image
    ctx.drawImage(state.sourceCanvas, metrics.imgX, metrics.imgY);

    // 3. Apply Redaction Regions (unless peeking original)
    if (!peek) {
      const listToDraw = state.regions.slice();
      if (includeOverlay && state.drag && state.drag.type === 'draw' && state.drag.draft) {
        listToDraw.push(state.drag.draft);
      }
      for (const reg of listToDraw) {
        applyRegionEffect(ctx, reg, metrics.imgX, metrics.imgY);
      }
    }

    if (state.polish.enabled) {
      ctx.restore();
      // Crisp 1px subtle border around window
      ctx.strokeStyle = 'rgba(0,0,0,0.12)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(metrics.pad, metrics.pad, metrics.imgW, metrics.imgH + metrics.titleH, metrics.radius);
      ctx.stroke();
    }

    // 4. Interactive Selection Handles & Live Drawing HUD (never exported!)
    if (includeOverlay && !peek) {
      const activeReg = state.regions.find((r) => r.id === state.selectedId);
      if (activeReg) {
        drawSelectionChrome(ctx, activeReg, metrics);
      }
      if (state.drag && state.drag.type === 'draw' && state.drag.draft) {
        drawDraftHud(ctx, state.drag.draft, metrics);
      }
    }
  }

  function applyRegionEffect(ctx, reg, offX, offY) {
    const x = Math.round(reg.x);
    const y = Math.round(reg.y);
    const w = Math.round(reg.w);
    const h = Math.round(reg.h);
    if (w < 2 || h < 2) return;

    const dx = offX + x;
    const dy = offY + y;

    if (reg.mode === 'blackout') {
      ctx.save();
      ctx.fillStyle = reg.color || '#0B0B0D';
      ctx.fillRect(dx, dy, w, h);
      if (reg.stamp && w >= 64 && h >= 18) {
        const fontSize = Math.max(10, Math.min(20, Math.floor(Math.min(h * 0.55, w / 9.5))));
        const isLightFill = isLightHex(reg.color || '#0B0B0D');
        ctx.fillStyle = isLightFill ? '#111113' : '#F4F0E8';
        ctx.font = `700 ${fontSize}px ui-monospace, Menlo, Consolas, monospace`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText('[REDACTED]', dx + w / 2, dy + h / 2);
      }
      ctx.restore();
      return;
    }

    if (reg.mode === 'pixelate') {
      const srcW = state.sourceCanvas.width;
      const srcH = state.sourceCanvas.height;
      const cx = Math.max(0, Math.min(srcW - 1, x));
      const cy = Math.max(0, Math.min(srcH - 1, y));
      const cw = Math.max(1, Math.min(srcW - cx, w));
      const ch = Math.max(1, Math.min(srcH - cy, h));
      const block = Math.max(6, Math.round(reg.pixelSize || 18));

      const srcCtx = state.sourceCanvas.getContext('2d', { willReadFrequently: true });
      const imgData = srcCtx.getImageData(cx, cy, cw, ch);
      const data = imgData.data;

      // True block-averaging mosaic
      for (let by = 0; by < ch; by += block) {
        const bh = Math.min(block, ch - by);
        for (let bx = 0; bx < cw; bx += block) {
          const bw = Math.min(block, cw - bx);
          let r = 0, g = 0, b = 0, a = 0, cnt = 0;
          for (let py = by; py < by + bh; py++) {
            for (let px = bx; px < bx + bw; px++) {
              const i = (py * cw + px) * 4;
              r += data[i];
              g += data[i + 1];
              b += data[i + 2];
              a += data[i + 3];
              cnt++;
            }
          }
          const ar = Math.round(r / cnt);
          const ag = Math.round(g / cnt);
          const ab = Math.round(b / cnt);
          const aa = Math.round(a / cnt);
          for (let py = by; py < by + bh; py++) {
            for (let px = bx; px < bx + bw; px++) {
              const i = (py * cw + px) * 4;
              data[i] = ar;
              data[i + 1] = ag;
              data[i + 2] = ab;
              data[i + 3] = aa;
            }
          }
        }
      }
      const tmp = document.createElement('canvas');
      tmp.width = cw;
      tmp.height = ch;
      tmp.getContext('2d').putImageData(imgData, 0, 0);
      ctx.drawImage(tmp, offX + cx, offY + cy);
      return;
    }

    if (reg.mode === 'blur') {
      const radius = Math.max(4, Math.round(reg.blurRadius || 18));
      const pad = radius * 2;
      const srcW = state.sourceCanvas.width;
      const srcH = state.sourceCanvas.height;
      const sx = Math.max(0, x - pad);
      const sy = Math.max(0, y - pad);
      const sx2 = Math.min(srcW, x + w + pad);
      const sy2 = Math.min(srcH, y + h + pad);
      const sw = sx2 - sx;
      const sh = sy2 - sy;
      if (sw < 1 || sh < 1) return;

      const tmp = document.createElement('canvas');
      tmp.width = sw;
      tmp.height = sh;
      const tctx = tmp.getContext('2d');

      const supportsFilter = typeof tctx.filter === 'string';
      if (supportsFilter) {
        tctx.filter = `blur(${radius}px)`;
        // Draw twice for strong opaque privacy blur without translucent edges
        tctx.drawImage(state.sourceCanvas, sx, sy, sw, sh, 0, 0, sw, sh);
        tctx.drawImage(tmp, 0, 0);
      } else {
        tctx.drawImage(state.sourceCanvas, sx, sy, sw, sh, 0, 0, sw, sh);
        const blurred = fallbackBoxBlur(tctx.getImageData(0, 0, sw, sh), radius);
        tctx.putImageData(blurred, 0, 0);
      }

      ctx.save();
      ctx.beginPath();
      ctx.rect(dx, dy, w, h);
      ctx.clip();
      ctx.drawImage(tmp, offX + sx, offY + sy);
      ctx.restore();
      return;
    }

    if (reg.mode === 'highlight') {
      const col = reg.color || '#DC2626';
      const sw = Math.max(2, reg.strokeWidth || 4);
      ctx.save();
      if (reg.tint) {
        ctx.fillStyle = hexToRgba(col, 0.12);
        ctx.fillRect(dx, dy, w, h);
      }
      ctx.strokeStyle = col;
      ctx.lineWidth = sw;
      ctx.strokeRect(dx + sw / 2, dy + sw / 2, Math.max(1, w - sw), Math.max(1, h - sw));
      ctx.restore();
    }
  }

  function getHandleScale() {
    const rect = els.editorCanvas.getBoundingClientRect();
    if (!rect.width) return 1;
    return els.editorCanvas.width / rect.width;
  }

  function getHandles(reg, metrics) {
    const x = metrics.imgX + reg.x;
    const y = metrics.imgY + reg.y;
    const w = reg.w;
    const h = reg.h;
    return [
      { id: 'nw', x: x, y: y },
      { id: 'n', x: x + w / 2, y: y },
      { id: 'ne', x: x + w, y: y },
      { id: 'e', x: x + w, y: y + h / 2 },
      { id: 'se', x: x + w, y: y + h },
      { id: 's', x: x + w / 2, y: y + h },
      { id: 'sw', x: x, y: y + h },
      { id: 'w', x: x, y: y + h / 2 },
    ];
  }

  function drawSelectionChrome(ctx, reg, metrics) {
    const s = getHandleScale();
    const x = metrics.imgX + reg.x;
    const y = metrics.imgY + reg.y;
    ctx.save();
    ctx.strokeStyle = '#DC2626';
    ctx.lineWidth = Math.max(1.5, 2 * s);
    ctx.setLineDash([6 * s, 4 * s]);
    ctx.strokeRect(x, y, reg.w, reg.h);
    ctx.setLineDash([]);

    const hs = Math.max(7, 8.5 * s);
    for (const pt of getHandles(reg, metrics)) {
      ctx.fillStyle = '#FFFFFF';
      ctx.strokeStyle = '#DC2626';
      ctx.lineWidth = Math.max(1.5, 1.8 * s);
      ctx.fillRect(pt.x - hs / 2, pt.y - hs / 2, hs, hs);
      ctx.strokeRect(pt.x - hs / 2, pt.y - hs / 2, hs, hs);
    }
    ctx.restore();
  }

  function drawDraftHud(ctx, draft, metrics) {
    const s = getHandleScale();
    const x = metrics.imgX + draft.x;
    const y = metrics.imgY + draft.y;
    ctx.save();
    ctx.strokeStyle = '#DC2626';
    ctx.lineWidth = Math.max(1.2, 1.6 * s);
    ctx.strokeRect(x, y, draft.w, draft.h);

    const label = `${Math.round(draft.w)} × ${Math.round(draft.h)} px`;
    const fontSize = Math.round(11.5 * s);
    ctx.font = `700 ${fontSize}px ui-monospace, Menlo, monospace`;
    const tw = ctx.measureText(label).width;
    const padX = 6 * s;
    const boxH = 20 * s;
    const bx = x;
    const by = y - boxH - 4 * s > 0 ? y - boxH - 4 * s : y + 4 * s;
    ctx.fillStyle = '#111113';
    ctx.fillRect(bx, by, tw + padX * 2, boxH);
    ctx.fillStyle = '#FFFFFF';
    ctx.textBaseline = 'middle';
    ctx.fillText(label, bx + padX, by + boxH / 2);
    ctx.restore();
  }

  function renderCanvas() {
    if (!state.sourceCanvas) return;
    renderComposite(els.editorCanvas, {
      includeOverlay: true,
      peekOriginal: state.peekOriginal,
    });
    const m = getCompositeMetrics();
    els.exportResLabel.textContent = `${m.canvasW} × ${m.canvasH}`;
  }

  // ---------- Utilities ----------
  function hexToRgba(hex, alpha) {
    const clean = hex.replace('#', '');
    const full = clean.length === 3 ? clean.split('').map((c) => c + c).join('') : clean;
    const n = parseInt(full, 16);
    const r = (n >> 16) & 255;
    const g = (n >> 8) & 255;
    const b = n & 255;
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }

  function isLightHex(hex) {
    const clean = hex.replace('#', '');
    const full = clean.length === 3 ? clean.split('').map((c) => c + c).join('') : clean;
    const n = parseInt(full, 16);
    const r = (n >> 16) & 255;
    const g = (n >> 8) & 255;
    const b = n & 255;
    return 0.299 * r + 0.587 * g + 0.114 * b > 175;
  }

  function formatBytes(b) {
    if (b < 1024) return `${b} B`;
    if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
    return `${(b / 1048576).toFixed(2)} MB`;
  }

  // ---------- Loading Images ----------
  async function loadImageFromFile(file) {
    if (!file || !file.type.startsWith('image/')) {
      showToast('Please provide a valid image file (PNG, JPEG, WebP, etc.).');
      return;
    }
    const buf = await file.arrayBuffer();
    const meta = inspectImageMetadata(buf, file.type, file.name);

    const blobUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(blobUrl);
      const src = document.createElement('canvas');
      src.width = img.naturalWidth;
      src.height = img.naturalHeight;
      src.getContext('2d').drawImage(img, 0, 0);
      mountSourceCanvas(src, meta);
    };
    img.onerror = () => {
      URL.revokeObjectURL(blobUrl);
      showToast('Unable to decode this image.');
    };
    img.src = blobUrl;
  }

  function loadDemoScreenshot() {
    const demoCanvas = createDemoScreenshotCanvas();
    const demoMeta = {
      fileName: 'acme-prod-credentials.png',
      mimeType: 'image/png',
      byteLength: 0,
      hasExif: false,
      hasGps: false,
      findings: ['Procedurally generated local demo canvas (0 network bytes)'],
    };
    mountSourceCanvas(demoCanvas, demoMeta);
    showToast('Demo SaaS screenshot loaded — drag to redact keys & PII!');
  }

  function mountSourceCanvas(srcCanvas, meta) {
    state.sourceCanvas = srcCanvas;
    state.sourceMeta = meta;
    state.fileName = meta.fileName || 'screenshot.png';
    state.regions = [];
    state.selectedId = null;
    state.history = [];
    state.historyIdx = -1;
    state.peekOriginal = false;
    pushHistory();

    els.emptyDrop.classList.add('hidden');
    els.canvasContainer.classList.remove('hidden');
    els.canvasStatusBar.classList.remove('hidden');
    els.statusFileName.textContent = state.fileName;
    els.statusDimensions.textContent = `${srcCanvas.width} × ${srcCanvas.height} px`;

    renderExifInspector(meta);
    syncSelectionUI();
    renderCanvas();
  }

  function renderExifInspector(meta) {
    if (!meta) return;
    if (meta.hasGps) {
      els.exifBadge.textContent = 'GPS + EXIF FOUND';
      els.exifBadge.className = 'badge badge-danger';
      els.exifSummary.textContent = `Detected embedded location/EXIF metadata in ${meta.fileName} (${formatBytes(meta.byteLength)}). It will be completely stripped on export.`;
    } else if (meta.hasExif) {
      els.exifBadge.textContent = 'METADATA FOUND';
      els.exifBadge.className = 'badge badge-warn';
      els.exifSummary.textContent = `Detected embedded metadata markers in ${meta.fileName} (${formatBytes(meta.byteLength)}). Export removes all of them.`;
    } else {
      els.exifBadge.textContent = 'CLEAN SOURCE';
      els.exifBadge.className = 'badge badge-ok';
      els.exifSummary.textContent = meta.byteLength
        ? `No EXIF/GPS markers detected in ${meta.fileName} (${formatBytes(meta.byteLength)}). Export still re-encodes a clean bitmap.`
        : `Ready to redact ${meta.fileName}.`;
    }

    if (meta.findings && meta.findings.length > 0) {
      els.exifDetails.innerHTML = '';
      for (const f of meta.findings) {
        const li = document.createElement('li');
        li.textContent = `• ${f}`;
        els.exifDetails.appendChild(li);
      }
      els.exifDetails.classList.remove('hidden');
    } else {
      els.exifDetails.classList.add('hidden');
    }
  }

  // ---------- Selection & Region List Sync ----------
  function syncSelectionUI() {
    const sel = state.regions.find((r) => r.id === state.selectedId);
    els.regionCountBadge.textContent = String(state.regions.length);

    if (sel) {
      els.selectedPanel.classList.remove('hidden');
      els.selectedCoords.textContent = `x: ${Math.round(sel.x)} · y: ${Math.round(sel.y)} · ${Math.round(sel.w)}×${Math.round(sel.h)} px`;
      els.selectedModePills.querySelectorAll('button').forEach((b) => {
        b.classList.toggle('active', b.dataset.selMode === sel.mode);
      });
    } else {
      els.selectedPanel.classList.add('hidden');
    }

    if (state.regions.length === 0) {
      els.regionList.innerHTML = '<li class="region-empty">Drag on the canvas to mask sensitive text, keys, or faces.</li>';
    } else {
      const frag = document.createDocumentFragment();
      state.regions.forEach((reg, idx) => {
        const li = document.createElement('li');
        li.className = 'region-item' + (reg.id === state.selectedId ? ' selected' : '');
        const label = document.createElement('span');
        label.className = 'mono';
        label.textContent = `#${idx + 1} ${reg.mode.toUpperCase()} (${Math.round(reg.w)}×${Math.round(reg.h)})`;
        const del = document.createElement('button');
        del.type = 'button';
        del.className = 'region-del';
        del.textContent = '×';
        del.title = 'Delete region';
        del.addEventListener('click', (e) => {
          e.stopPropagation();
          deleteRegion(reg.id);
        });
        li.addEventListener('click', () => {
          state.selectedId = reg.id;
          syncSelectionUI();
          renderCanvas();
        });
        li.appendChild(label);
        li.appendChild(del);
        frag.appendChild(li);
      });
      els.regionList.innerHTML = '';
      els.regionList.appendChild(frag);
    }

    updateHistoryButtons();
  }

  function deleteRegion(id) {
    const before = state.regions.length;
    state.regions = state.regions.filter((r) => r.id !== id);
    if (state.regions.length !== before) {
      if (state.selectedId === id) state.selectedId = null;
      pushHistory();
      syncSelectionUI();
      renderCanvas();
    }
  }

  function makeRegionFromConfig(x, y, w, h, mode) {
    const m = mode || state.activeTool;
    return {
      id: state.nextRegionId++,
      mode: m,
      x,
      y,
      w,
      h,
      color: m === 'highlight' ? state.toolConfig.calloutColor : state.toolConfig.blackoutColor,
      stamp: state.toolConfig.blackoutStamp,
      pixelSize: state.toolConfig.pixelSize,
      blurRadius: state.toolConfig.blurRadius,
      strokeWidth: state.toolConfig.strokeWidth,
      tint: state.toolConfig.calloutTint,
    };
  }

  function applyConfigToSelected(updater) {
    const sel = state.regions.find((r) => r.id === state.selectedId);
    if (!sel) return;
    updater(sel);
    renderCanvas();
  }

  // ---------- Pointer / Hit-Testing on Canvas ----------
  function pointerToImageCoords(evt) {
    const rect = els.editorCanvas.getBoundingClientRect();
    const scaleX = els.editorCanvas.width / rect.width;
    const scaleY = els.editorCanvas.height / rect.height;
    const cx = (evt.clientX - rect.left) * scaleX;
    const cy = (evt.clientY - rect.top) * scaleY;
    const m = getCompositeMetrics();
    return {
      canvasX: cx,
      canvasY: cy,
      imgX: cx - m.imgX,
      imgY: cy - m.imgY,
      clampedX: Math.max(0, Math.min(m.imgW, cx - m.imgX)),
      clampedY: Math.max(0, Math.min(m.imgH, cy - m.imgY)),
    };
  }

  function hitTestHandle(canvasX, canvasY, reg, metrics) {
    const s = getHandleScale();
    const radius = Math.max(9, 10 * s);
    for (const pt of getHandles(reg, metrics)) {
      if (Math.abs(canvasX - pt.x) <= radius && Math.abs(canvasY - pt.y) <= radius) {
        return pt.id;
      }
    }
    return null;
  }

  function hitTestRegion(imgX, imgY) {
    for (let i = state.regions.length - 1; i >= 0; i--) {
      const r = state.regions[i];
      if (imgX >= r.x && imgX <= r.x + r.w && imgY >= r.y && imgY <= r.y + r.h) {
        return r;
      }
    }
    return null;
  }

  function handleCursorFor(handleId) {
    const map = {
      nw: 'nwse-resize',
      se: 'nwse-resize',
      ne: 'nesw-resize',
      sw: 'nesw-resize',
      n: 'ns-resize',
      s: 'ns-resize',
      e: 'ew-resize',
      w: 'ew-resize',
    };
    return map[handleId] || 'crosshair';
  }

  els.editorCanvas.addEventListener('pointerdown', (e) => {
    if (!state.sourceCanvas || state.peekOriginal) return;
    e.preventDefault();
    els.editorCanvas.setPointerCapture(e.pointerId);

    const pos = pointerToImageCoords(e);
    const metrics = getCompositeMetrics();

    // 1. Check resize handles of currently selected region
    const currentSel = state.regions.find((r) => r.id === state.selectedId);
    if (currentSel) {
      const handle = hitTestHandle(pos.canvasX, pos.canvasY, currentSel, metrics);
      if (handle) {
        state.drag = {
          type: 'resize',
          handle,
          regionId: currentSel.id,
          startX: pos.clampedX,
          startY: pos.clampedY,
          orig: { x: currentSel.x, y: currentSel.y, w: currentSel.w, h: currentSel.h },
          changed: false,
        };
        return;
      }
    }

    // 2. Check clicking inside an existing region to select & move
    const hit = hitTestRegion(pos.imgX, pos.imgY);
    if (hit) {
      state.selectedId = hit.id;
      syncSelectionUI();
      renderCanvas();
      state.drag = {
        type: 'move',
        regionId: hit.id,
        startX: pos.clampedX,
        startY: pos.clampedY,
        orig: { x: hit.x, y: hit.y, w: hit.w, h: hit.h },
        changed: false,
      };
      return;
    }

    // 3. Otherwise start drawing a new redaction rectangle
    state.selectedId = null;
    syncSelectionUI();
    state.drag = {
      type: 'draw',
      startX: pos.clampedX,
      startY: pos.clampedY,
      draft: makeRegionFromConfig(pos.clampedX, pos.clampedY, 0, 0, state.activeTool),
    };
    renderCanvas();
  });

  els.editorCanvas.addEventListener('pointermove', (e) => {
    if (!state.sourceCanvas) return;
    const pos = pointerToImageCoords(e);
    const m = getCompositeMetrics();
    els.statusCursor.textContent = `x: ${Math.round(pos.clampedX)} y: ${Math.round(pos.clampedY)}`;

    if (!state.drag) {
      // Update hover cursor
      const currentSel = state.regions.find((r) => r.id === state.selectedId);
      if (currentSel) {
        const h = hitTestHandle(pos.canvasX, pos.canvasY, currentSel, m);
        if (h) {
          els.editorCanvas.style.cursor = handleCursorFor(h);
          return;
        }
      }
      const hit = hitTestRegion(pos.imgX, pos.imgY);
      els.editorCanvas.style.cursor = hit ? 'move' : 'crosshair';
      return;
    }

    if (state.drag.type === 'draw') {
      const x1 = Math.min(state.drag.startX, pos.clampedX);
      const y1 = Math.min(state.drag.startY, pos.clampedY);
      const x2 = Math.max(state.drag.startX, pos.clampedX);
      const y2 = Math.max(state.drag.startY, pos.clampedY);
      state.drag.draft.x = x1;
      state.drag.draft.y = y1;
      state.drag.draft.w = x2 - x1;
      state.drag.draft.h = y2 - y1;
      renderCanvas();
      return;
    }

    const reg = state.regions.find((r) => r.id === state.drag.regionId);
    if (!reg) return;

    if (state.drag.type === 'move') {
      const dx = pos.clampedX - state.drag.startX;
      const dy = pos.clampedY - state.drag.startY;
      if (Math.abs(dx) > 1 || Math.abs(dy) > 1) state.drag.changed = true;
      reg.x = Math.max(0, Math.min(m.imgW - reg.w, state.drag.orig.x + dx));
      reg.y = Math.max(0, Math.min(m.imgH - reg.h, state.drag.orig.y + dy));
      syncSelectionUI();
      renderCanvas();
      return;
    }

    if (state.drag.type === 'resize') {
      const o = state.drag.orig;
      let left = o.x;
      let top = o.y;
      let right = o.x + o.w;
      let bottom = o.y + o.h;
      const h = state.drag.handle;

      if (h.includes('w')) left = Math.min(right - MIN_REGION_PX, Math.max(0, pos.clampedX));
      if (h.includes('e')) right = Math.max(left + MIN_REGION_PX, Math.min(m.imgW, pos.clampedX));
      if (h.includes('n')) top = Math.min(bottom - MIN_REGION_PX, Math.max(0, pos.clampedY));
      if (h.includes('s')) bottom = Math.max(top + MIN_REGION_PX, Math.min(m.imgH, pos.clampedY));

      reg.x = left;
      reg.y = top;
      reg.w = right - left;
      reg.h = bottom - top;
      state.drag.changed = true;
      syncSelectionUI();
      renderCanvas();
    }
  });

  function finishDrag() {
    if (!state.drag) return;
    const d = state.drag;
    state.drag = null;

    if (d.type === 'draw' && d.draft) {
      if (d.draft.w >= MIN_REGION_PX && d.draft.h >= MIN_REGION_PX) {
        state.regions.push(d.draft);
        state.selectedId = d.draft.id;
        pushHistory();
      }
      syncSelectionUI();
      renderCanvas();
      return;
    }

    if ((d.type === 'move' || d.type === 'resize') && d.changed) {
      pushHistory();
      syncSelectionUI();
      renderCanvas();
    }
  }

  els.editorCanvas.addEventListener('pointerup', finishDrag);
  els.editorCanvas.addEventListener('pointercancel', finishDrag);

  // ---------- Tool Selection & Controls ----------
  function setActiveTool(tool) {
    state.activeTool = tool;
    document.querySelectorAll('.tool-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tool === tool);
    });
    els.optBlackout.classList.toggle('hidden', tool !== 'blackout');
    els.optPixelate.classList.toggle('hidden', tool !== 'pixelate');
    els.optBlur.classList.toggle('hidden', tool !== 'blur');
    els.optHighlight.classList.toggle('hidden', tool !== 'highlight');
  }

  document.querySelectorAll('.tool-btn').forEach((btn) => {
    btn.addEventListener('click', () => setActiveTool(btn.dataset.tool));
  });

  // Blackout controls
  document.querySelectorAll('[data-blackout-color]').forEach((dot) => {
    dot.addEventListener('click', () => {
      document.querySelectorAll('[data-blackout-color]').forEach((d) => d.classList.remove('active'));
      dot.classList.add('active');
      const col = dot.dataset.blackoutColor;
      state.toolConfig.blackoutColor = col;
      els.inpBlackoutColor.value = col;
      applyConfigToSelected((r) => {
        if (r.mode === 'blackout') r.color = col;
      });
    });
  });

  els.inpBlackoutColor.addEventListener('input', () => {
    const col = els.inpBlackoutColor.value;
    state.toolConfig.blackoutColor = col;
    document.querySelectorAll('[data-blackout-color]').forEach((d) => d.classList.remove('active'));
    applyConfigToSelected((r) => {
      if (r.mode === 'blackout') r.color = col;
    });
  });

  els.chkBlackoutStamp.addEventListener('change', () => {
    state.toolConfig.blackoutStamp = els.chkBlackoutStamp.checked;
    applyConfigToSelected((r) => {
      if (r.mode === 'blackout') {
        r.stamp = state.toolConfig.blackoutStamp;
        pushHistory();
      }
    });
  });

  // Pixelate controls
  els.rngPixelSize.addEventListener('input', () => {
    const v = parseInt(els.rngPixelSize.value, 10);
    state.toolConfig.pixelSize = v;
    els.lblPixelSize.textContent = `${v} px`;
    applyConfigToSelected((r) => {
      if (r.mode === 'pixelate') r.pixelSize = v;
    });
  });

  // Blur controls
  els.rngBlurRadius.addEventListener('input', () => {
    const v = parseInt(els.rngBlurRadius.value, 10);
    state.toolConfig.blurRadius = v;
    els.lblBlurRadius.textContent = `${v} px`;
    applyConfigToSelected((r) => {
      if (r.mode === 'blur') r.blurRadius = v;
    });
  });

  // Callout controls
  document.querySelectorAll('[data-callout-color]').forEach((dot) => {
    dot.addEventListener('click', () => {
      document.querySelectorAll('[data-callout-color]').forEach((d) => d.classList.remove('active'));
      dot.classList.add('active');
      const col = dot.dataset.calloutColor;
      state.toolConfig.calloutColor = col;
      els.inpCalloutColor.value = col;
      applyConfigToSelected((r) => {
        if (r.mode === 'highlight') r.color = col;
      });
    });
  });

  els.inpCalloutColor.addEventListener('input', () => {
    const col = els.inpCalloutColor.value;
    state.toolConfig.calloutColor = col;
    document.querySelectorAll('[data-callout-color]').forEach((d) => d.classList.remove('active'));
    applyConfigToSelected((r) => {
      if (r.mode === 'highlight') r.color = col;
    });
  });

  els.rngStrokeWidth.addEventListener('input', () => {
    const v = parseInt(els.rngStrokeWidth.value, 10);
    state.toolConfig.strokeWidth = v;
    els.lblStrokeWidth.textContent = `${v} px`;
    applyConfigToSelected((r) => {
      if (r.mode === 'highlight') r.strokeWidth = v;
    });
  });

  els.chkCalloutTint.addEventListener('change', () => {
    state.toolConfig.calloutTint = els.chkCalloutTint.checked;
    applyConfigToSelected((r) => {
      if (r.mode === 'highlight') r.tint = state.toolConfig.calloutTint;
    });
  });

  // Selected region mode switcher
  els.selectedModePills.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-sel-mode]');
    if (!btn) return;
    const newMode = btn.dataset.selMode;
    const sel = state.regions.find((r) => r.id === state.selectedId);
    if (!sel) return;
    sel.mode = newMode;
    if (newMode === 'blackout') sel.color = state.toolConfig.blackoutColor;
    if (newMode === 'highlight') sel.color = state.toolConfig.calloutColor;
    pushHistory();
    setActiveTool(newMode);
    syncSelectionUI();
    renderCanvas();
  });

  els.btnDeleteSelected.addEventListener('click', () => {
    if (state.selectedId != null) deleteRegion(state.selectedId);
  });

  // ---------- Presentation Polish Controls ----------
  els.chkPolish.addEventListener('change', () => {
    const on = els.chkPolish.checked;
    state.polish.enabled = on;
    els.polishControls.classList.toggle('disabled', !on);
    els.rngPolishPad.disabled = !on;
    els.rngPolishRadius.disabled = !on;
    els.chkWindowDots.disabled = !on;
    renderCanvas();
  });

  els.rngPolishPad.addEventListener('input', () => {
    state.polish.padding = parseInt(els.rngPolishPad.value, 10);
    els.lblPolishPad.textContent = `${state.polish.padding} px`;
    renderCanvas();
  });

  els.rngPolishRadius.addEventListener('input', () => {
    state.polish.radius = parseInt(els.rngPolishRadius.value, 10);
    els.lblPolishRadius.textContent = `${state.polish.radius} px`;
    renderCanvas();
  });

  els.chkWindowDots.addEventListener('change', () => {
    state.polish.windowDots = els.chkWindowDots.checked;
    renderCanvas();
  });

  els.backdropGrid.addEventListener('click', (e) => {
    const chip = e.target.closest('button[data-bd]');
    if (!chip) return;
    state.polish.backdrop = chip.dataset.bd;
    els.backdropGrid.querySelectorAll('.bd-chip').forEach((c) => c.classList.toggle('active', c === chip));
    renderCanvas();
  });

  // ---------- Export & Clipboard ----------
  els.formatSegmented.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-fmt]');
    if (!btn) return;
    state.exportFmt = btn.dataset.fmt;
    els.formatSegmented.querySelectorAll('.fmt-btn').forEach((b) => b.classList.toggle('active', b === btn));
    els.qualityWrap.classList.toggle('hidden', state.exportFmt === 'image/png');
  });

  els.rngQuality.addEventListener('input', () => {
    const v = parseInt(els.rngQuality.value, 10);
    state.exportQuality = v / 100;
    els.lblQuality.textContent = `${v}%`;
  });

  function renderCleanExportBlob(mimeType, quality) {
    return new Promise((resolve, reject) => {
      const exportCanvas = document.createElement('canvas');
      renderComposite(exportCanvas, { includeOverlay: false, peekOriginal: false });

      // If JPEG and transparent areas exist, composite over white first
      if (mimeType === 'image/jpeg') {
        const flat = document.createElement('canvas');
        flat.width = exportCanvas.width;
        flat.height = exportCanvas.height;
        const fctx = flat.getContext('2d');
        fctx.fillStyle = '#FFFFFF';
        fctx.fillRect(0, 0, flat.width, flat.height);
        fctx.drawImage(exportCanvas, 0, 0);
        flat.toBlob((blob) => (blob ? resolve(blob) : reject(new Error('Export failed'))), mimeType, quality);
        return;
      }

      exportCanvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error('Export failed'))), mimeType, quality);
    });
  }

  els.btnDownload.addEventListener('click', async () => {
    if (!state.sourceCanvas) return;
    try {
      const extMap = { 'image/png': 'png', 'image/webp': 'webp', 'image/jpeg': 'jpg' };
      const ext = extMap[state.exportFmt] || 'png';
      const base = state.fileName.replace(/\.[^.]+$/, '');
      const blob = await renderCleanExportBlob(state.exportFmt, state.exportQuality);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${base}-redacted.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`Exported clean ${ext.toUpperCase()} (${formatBytes(blob.size)}) · EXIF stripped`);
    } catch (err) {
      showToast(`Export failed: ${err.message}`);
    }
  });

  els.btnCopyClipboard.addEventListener('click', async () => {
    if (!state.sourceCanvas) return;
    if (!navigator.clipboard || typeof ClipboardItem === 'undefined') {
      showToast('Clipboard image write requires HTTPS or localhost.');
      return;
    }
    try {
      const blob = await renderCleanExportBlob('image/png', 1);
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
      showToast('Copied redacted PNG to clipboard (EXIF stripped)!');
    } catch (_err) {
      showToast('Clipboard permission denied — use Download instead.');
    }
  });

  // ---------- Global Events: File Pickers, Drag & Drop, Paste, Shortcuts ----------
  els.fileInput.addEventListener('change', (e) => {
    if (e.target.files && e.target.files[0]) loadImageFromFile(e.target.files[0]);
    e.target.value = '';
  });
  els.fileInputHero.addEventListener('change', (e) => {
    if (e.target.files && e.target.files[0]) loadImageFromFile(e.target.files[0]);
    e.target.value = '';
  });

  els.btnDemoTop.addEventListener('click', loadDemoScreenshot);
  els.btnDemoHero.addEventListener('click', loadDemoScreenshot);
  els.btnUndo.addEventListener('click', undo);
  els.btnRedo.addEventListener('click', redo);

  els.btnClearRegions.addEventListener('click', () => {
    if (!state.regions.length) return;
    state.regions = [];
    state.selectedId = null;
    pushHistory();
    syncSelectionUI();
    renderCanvas();
    showToast('Cleared all redaction regions');
  });

  function setPeek(active) {
    if (!state.sourceCanvas) return;
    state.peekOriginal = active;
    els.peekBanner.classList.toggle('hidden', !active);
    els.btnPeek.classList.toggle('btn-crimson', active);
    renderCanvas();
  }

  els.btnPeek.addEventListener('pointerdown', () => setPeek(true));
  els.btnPeek.addEventListener('pointerup', () => setPeek(false));
  els.btnPeek.addEventListener('pointerleave', () => {
    if (state.peekOriginal) setPeek(false);
  });

  els.btnTheme.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    document.documentElement.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
  });

  // Drag & drop anywhere on window
  ['dragenter', 'dragover'].forEach((evt) => {
    window.addEventListener(evt, (e) => {
      e.preventDefault();
      els.workbench.classList.add('drag-over');
    });
  });
  window.addEventListener('dragleave', (e) => {
    if (e.relatedTarget === null) els.workbench.classList.remove('drag-over');
  });
  window.addEventListener('drop', (e) => {
    e.preventDefault();
    els.workbench.classList.remove('drag-over');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      loadImageFromFile(e.dataTransfer.files[0]);
    }
  });

  // Ctrl+V clipboard image paste
  window.addEventListener('paste', (e) => {
    const items = e.clipboardData && e.clipboardData.items;
    if (!items) return;
    for (const item of items) {
      if (item.type.startsWith('image/')) {
        const file = item.getAsFile();
        if (file) {
          e.preventDefault();
          loadImageFromFile(file);
          showToast('Pasted screenshot from clipboard!');
          return;
        }
      }
    }
  });

  // Keyboard shortcuts
  window.addEventListener('keydown', (e) => {
    if (e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA')) return;

    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === 'z' && !e.shiftKey) {
      e.preventDefault();
      undo();
      return;
    }
    if ((mod && e.key.toLowerCase() === 'y') || (mod && e.shiftKey && e.key.toLowerCase() === 'z')) {
      e.preventDefault();
      redo();
      return;
    }
    if ((e.key === 'Delete' || e.key === 'Backspace') && state.selectedId != null) {
      e.preventDefault();
      deleteRegion(state.selectedId);
      return;
    }
    if (e.code === 'Space' && state.sourceCanvas && !e.repeat) {
      e.preventDefault();
      setPeek(true);
      return;
    }
    if (!mod && e.key === '1') setActiveTool('blackout');
    if (!mod && e.key === '2') setActiveTool('pixelate');
    if (!mod && e.key === '3') setActiveTool('blur');
    if (!mod && e.key === '4') setActiveTool('highlight');
    if (e.key === 'Escape' && state.selectedId != null) {
      state.selectedId = null;
      syncSelectionUI();
      renderCanvas();
    }
  });

  window.addEventListener('keyup', (e) => {
    if (e.code === 'Space' && state.peekOriginal) {
      setPeek(false);
    }
  });
})();
