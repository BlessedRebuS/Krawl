# Deception Pages Management

Manage and bulk import/export deception pages from the dashboard's **Deception** tab.

## Automatic Startup Import

Place HTML files in `src/templates/deception/` to auto-import at startup. Double underscores map to path separators: `admin__login.html` → `/admin/login`.

Enable via config:
```yaml
deception:
  import_pages: true
```

Or environment variable:
```bash
export KRAWL_DECEPTION_IMPORT_PAGES=true
```

## Single File Operations

**Upload**: Click **Upload**, enter path, select file
**Download**: Click download icon on any page in the table

Supported types: HTML, HTM, XML, JSON, TXT, CSS, JS

## Bulk Operations

### Download (Bulk Export)
Export multiple pages as ZIP:
- **By selection**: Check boxes → click **Download**
- **By date**: Use date picker → click **Download** (exports pages before selected date)

### Upload (Bulk Import)
Import from ZIP file:
1. Navigate to `http://krawl:port/dashboard#deception` and click **Upload**
2. Select ZIP file
3. System auto-extracts files
4. Click **Upload**

## Custom JavaScript

Krawl can run your own JavaScript on the pages it serves, for example to
fingerprint visitors. Scripts from visitors never run, and your snippets are
never added to the dashboard.

| Page | Its own scripts | Your snippet |
|------|-----------------|--------------|
| AI-generated | Blocked | Runs |
| Uploaded or bundled | Run | Runs |
| Trap page (random links) | Run | Runs (default snippet only) |

**One page**: in the **Deception** tab, click the `<>` button of the page and
enter the code, without `<script>` tags.

**Every page**: set a default. A page with its own snippet uses that instead.

```yaml
deception:
  custom_js: |
    addEventListener('DOMContentLoaded', () => {
      navigator.sendBeacon('/collect', JSON.stringify({
        screen: screen.width + 'x' + screen.height,
        cores: navigator.hardwareConcurrency,
      }));
    });
```

What the snippet sends to Krawl is logged as `[POST DATA]` in `access.log` (first 200
characters).

The environment variable is `KRAWL_DECEPTION_CUSTOM_JS`, and the Helm value is
`config.deception.custom_js`.

Things to know:

- The snippet runs before the rest of the page loads. Wait for
  `DOMContentLoaded` to use page elements.
- To load an external script, create a `<script>` element from the snippet.
- Pages that run scripts are sandboxed, so they cannot reach the dashboard. They
  also have no cookies or `localStorage`, and cannot read `fetch` replies from
  Krawl. Forms and `sendBeacon` work.
- Only HTML pages get a snippet, not `.json`, `.env` and similar.
- Pages stored before 3.0.5 keep their own scripts blocked. Upload them
  again, or tick **Also run the scripts inside the page itself**.
- An AI page that you download and upload again counts as your own page, so
  check it for scripts first.

## Contributing Deception Templates via PR

Open a pull request with the label **`deception`** to submit new deception pages. This can include:

- **Attacker-generated templates**: HTML files scraped or collected from real attacker probes
- **Ad-hoc generated HTML files**: handcrafted or templated pages that mimic specific applications or endpoints (eg: custom bank pages / specific services)

### Guidelines
Avoid real secrets or credentials, use fake/template values only. Each file should return a realistic-looking response so scanners believe they found a real target

To upload custom files:
- Place files in `src/templates/deception/`
- Use `__` as path separator in filenames (e.g. `admin__login.html` → `/admin/login`)
- `.html` extension is stripped from the URL; other extensions (`.php`, `.json`, `.xml`, `.env`, etc.) are preserved

or 

- Use the **Generated Deception Templates** download button in the dashboard (authenticated) to export existing templates as a ZIP and use them as reference or a starting point. The downloaded files are already formatted.




