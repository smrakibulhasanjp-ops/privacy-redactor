<p align="center">
  <img src="./assets/banner.svg" alt="Privacy Redactor — 100% Local Screenshot Redactor, PII Masker & Automatic EXIF Stripper" width="100%">
</p>

# Privacy Redactor

**100% local screenshot redactor, PII masker, and automatic EXIF/GPS metadata stripper.**  
Drop a screenshot or hit `Ctrl+V`, mask API keys, emails, balances, or faces with irreversible blackout, pixelation, or Gaussian blur, optionally wrap in a crisp presentation frame, and export full-resolution PNG/WebP/JPEG — **without a single byte ever leaving your browser.**

---

## Key Features

- **Zero-Upload Privacy Guarantee** — Pure static HTML, CSS, and Vanilla JS. Zero servers, zero telemetry, zero external CDNs, zero build step. Disconnect your Wi-Fi and it works identically.
- **Instant Clipboard & Demo Workflow** — Paste screenshots directly with `Ctrl+V`, drag-and-drop any image, or click **Load Demo Screenshot** to practice redacting a procedurally generated SaaS credentials dashboard in 1 click.
- **4 Full-Resolution Redaction & Annotation Modes**:
  1. **Solid Blackout** — Cryptographically irreversible flat color fill (`#0B0B0D` or custom color) with optional `[REDACTED]` stamp.
  2. **Heavy Pixelate** — True block-averaging mosaic (`8–40px`) computed directly on pixel data.
  3. **Gaussian Blur** — Edge-clamped multi-pass blur (`6–48px`) with zero border leakage.
  4. **Highlight / Callout Box** — Non-destructive colored outline rectangle for bug reports & GitHub issues.
- **Interactive Studio Workbench** — Draw rectangles, click to select/move/resize via 8 handles, switch modes per region, full **Undo/Redo** history, and hold **`Space`** to peek the unredacted original.
- **Automatic EXIF & Metadata Stripping** — Inspects JPEG `APP1` (EXIF/XMP), GPS IFD pointers (`0x8825`), `APP13` (IPTC), `COM`, and PNG `eXIf`/`tEXt` chunks, then exports a freshly re-encoded pixel bitmap so all embedded metadata is physically discarded.
- **Presentation Polish Mode** — Optionally wrap your redacted screenshot in rounded corners, soft drop shadow, subtle macOS window dots, and a studio backdrop before copying to clipboard or downloading.

---

## Security Note: Why Solid Blackout Beats Blur & Pixelation

> **Important for high-security secrets (API keys, passwords, credit cards, tokens):**  
> Research tools such as *Depix* and modern neural deblurring models have demonstrated that **Gaussian blur and low-block-size pixelation can sometimes be partially reversed** when applied to known monospace fonts on uniform backgrounds.
>
> - Use **Solid Blackout** (mode `1`) for **API keys, tokens, passwords, emails, and financial numbers** — overwriting pixels with a flat constant color destroys 100% of the underlying entropy and is mathematically irreversible.
> - Reserve **Pixelate** (`2`) and **Blur** (`3`) for photos, faces, avatars, or non-critical background context.

---

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+V` / `Cmd+V` | Paste screenshot directly from clipboard |
| `1` | Switch to **Solid Blackout** tool |
| `2` | Switch to **Heavy Pixelate** tool |
| `3` | Switch to **Gaussian Blur** tool |
| `4` | Switch to **Highlight / Callout Box** tool |
| `Hold Space` | Peek unredacted original image |
| `Ctrl+Z` / `Cmd+Z` | Undo last change |
| `Ctrl+Y` / `Cmd+Shift+Z` | Redo |
| `Delete` / `Backspace` | Delete currently selected region |
| `Escape` | Deselect active region |

---

## Deploy Free on GitHub Pages (Zero Build)

1. Fork or push this repository to GitHub (`.nojekyll` is already included).
2. Go to **Settings → Pages → Source: Deploy from a branch (`main` / `/root`)**.
3. Open your live URL — or simply clone the folder and double-click `index.html` offline:

```bash
git clone https://github.com/your-username/privacy-redactor.git
cd privacy-redactor
# Open index.html directly or serve locally:
python3 -m http.server 8080
```

---

## Project Structure

```text
privacy-redactor/
├── index.html        # Three-pane studio UI (tool rail, workbench, EXIF/export inspector)
├── styles.css        # Warm editorial light studio + darkroom theme
├── app.js            # Canvas redaction engine, EXIF binary parser, demo generator & export
├── assets/
│   └── banner.svg    # Swiss-editorial redacted document banner
├── .nojekyll
├── .gitignore
└── LICENSE           # MIT (2026)
```

---

## License

[MIT License](./LICENSE) © 2026 Privacy Redactor Contributors.
