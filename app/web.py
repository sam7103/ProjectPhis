"""Simple optional Flask web interface."""

try:
    from flask import Flask, render_template, request
    from .main import analyze_url
    from . import database
    from .extractor import extract_links
except ImportError:
    from flask import Flask, render_template, request
    from main import analyze_url
    import database
    from extractor import extract_links


app = Flask(__name__)

PAGE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ProjectPhis - Link Risk Scanner</title>
  <style>
    :root{--navy:#0b1528;--blue:#315cea;--blue-soft:#eef3ff;--ink:#182033;--muted:#697386;
      --line:#e2e7ef;--safe:#16845b;--suspicious:#b7791f;--danger:#c83b4d;--panel:#fff}
    *{box-sizing:border-box}
    body{margin:0;background:#f5f7fb;color:var(--ink);font-family:Inter,"Segoe UI",Arial,sans-serif}
    .topbar{height:64px;background:var(--navy);color:white;display:flex;align-items:center;border-bottom:1px solid #202e49}
    .topbar-inner{width:min(1120px,calc(100% - 32px));margin:auto;display:flex;align-items:center;justify-content:space-between}
    .brand{display:flex;align-items:center;gap:10px;font-size:19px;font-weight:760;letter-spacing:.1px}
    .brand-mark{width:32px;height:32px;background:#315cea;border-radius:8px;display:grid;place-items:center;font-size:15px}
    .topnote{color:#aeb8cc;font-size:12px;border:1px solid #30405e;border-radius:999px;padding:6px 10px}
    main{width:min(1120px,calc(100% - 32px));margin:30px auto 50px}
    .hero{margin:0 0 22px}
    .hero h1{font-size:32px;margin:0 0 7px;letter-spacing:-.7px}
    .hero p{color:var(--muted);margin:0;font-size:15px}
    .grid{display:grid;grid-template-columns:minmax(0,1.18fr) minmax(300px,.82fr);gap:22px}
    .card{background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:0 8px 24px rgba(22,38,68,.05)}
    .input-card{padding:22px}
    .field-label{display:block;font-weight:700;margin-bottom:10px}
    textarea{width:100%;height:158px;resize:vertical;border:1.5px solid #cbd6e6;border-radius:12px;padding:15px;
      font:15px/1.5 inherit;color:var(--ink);outline:none;transition:.2s}
    textarea:focus{border-color:var(--blue);box-shadow:0 0 0 3px rgba(49,92,234,.12)}
    .actions{display:flex;gap:10px;margin-top:14px}
    button,.button{border:0;border-radius:10px;padding:11px 16px;font-weight:700;cursor:pointer;text-decoration:none}
    .primary{background:var(--blue);color:white;flex:1}
    .primary:hover{background:#274fc8}
    .secondary{background:var(--blue-soft);color:#254b94}
    .quiet{background:#edf0f5;color:#465166}
    .privacy{color:var(--muted);font-size:12px;text-align:center;margin:14px 0 0}
    .result-card{padding:22px}
    .empty{min-height:248px;display:grid;place-items:center;text-align:center;color:var(--muted)}
    .empty-icon{width:62px;height:62px;border-radius:14px;background:var(--blue-soft);color:var(--blue);
      display:grid;place-items:center;margin:0 auto 12px;font-size:27px}
    .score-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}
    .score-number{font-size:48px;font-weight:780;letter-spacing:-2px;line-height:1}
    .score-number small{font-size:15px;color:var(--muted);letter-spacing:0}
    .badge{border-radius:999px;padding:7px 11px;font-size:13px;font-weight:800}
    .safe{background:#dcf7e8;color:#137844}.suspicious{background:#fff3d2;color:#95600b}.dangerous{background:#ffe0e3;color:#ad2432}
    .meter{height:9px;background:#edf0f5;border-radius:999px;overflow:hidden;margin:22px 0}
    .fill{height:100%;border-radius:999px;transition:width .5s}
    .why-title{font-size:14px;font-weight:800;margin:18px 0 8px}
    ul{margin:0;padding-left:20px;color:#4e596d}li{margin:7px 0;font-size:14px}
    .result-actions{display:flex;gap:8px;margin-top:20px}
    .notice{margin:16px 0 0;padding:12px 14px;border-radius:10px;background:#eef6ff;color:#31517d;font-size:13px}
    .disclaimer{border-top:1px solid var(--line);margin-top:18px;padding-top:14px;color:var(--muted);font-size:11px;line-height:1.45}
    .toast{position:fixed;right:22px;bottom:22px;background:#172033;color:white;padding:12px 16px;border-radius:10px;
      opacity:0;transform:translateY(12px);pointer-events:none;transition:.25s}
    .toast.show{opacity:1;transform:translateY(0)}
    @media(max-width:760px){.grid{grid-template-columns:1fr}.hero h1{font-size:31px}.topnote{display:none}main{margin-top:24px}}
  </style>
</head>
<body>
  <header class="topbar"><div class="topbar-inner">
    <div class="brand"><div class="brand-mark">P</div>ProjectPhis</div>
    <div class="topnote">URL safety analysis</div>
  </div></header>
  <main>
    <section class="hero"><h1>URL Risk Scanner</h1><p>Inspect links and messages for phishing indicators.</p></section>
    <div class="grid">
      <section class="card input-card">
        <form method="post">
          <label class="field-label" for="text">URL or message</label>
          <textarea id="text" name="text" placeholder="Paste a URL or message containing links...">{{ text }}</textarea>
          <div class="actions"><button class="primary" type="submit">Scan for threats</button></div>
          <p class="privacy">No automatic opening or downloading. The first detected link is scanned.</p>
        </form>
      </section>
      <aside class="card result-card">
        {% if result %}
          {% set level = result.label.lower() %}
          {% set meter_color = '#18a058' if level == 'safe' else ('#e9a21a' if level == 'suspicious' else '#dc3545') %}
          <div class="score-head">
            <div class="score-number">{{ result.score }}<small>/100</small></div>
            <span class="badge {{ level }}">{{ result.label }}</span>
          </div>
          <div class="meter"><div class="fill" style="width:{{ result.score }}%;background:{{ meter_color }}"></div></div>
          <div class="why-title">Why this result?</div>
          <ul>{% for reason in result.reasons %}<li>{{ reason }}</li>{% else %}<li>No warning signs found.</li>{% endfor %}</ul>
          <div class="result-actions">
            <form method="post" action="/report"><input type="hidden" name="url" value="{{ scanned_url }}"><button class="secondary" type="submit">Report link</button></form>
            <button class="quiet" type="button" onclick="copyResult()">Copy result</button>
          </div>
          <textarea id="copyText" hidden>{{ result.score }}/100 {{ result.label }} - {{ result.reasons|join('; ') }}</textarea>
          <div class="disclaimer">Results are risk indicators, not a guarantee. A clean API result does not prove a link is legitimate.</div>
        {% else %}
          <div class="empty"><div><div class="empty-icon">⌕</div><strong>Analysis report</strong><br><span>Submit a URL or message to begin.</span></div></div>
        {% endif %}
      </aside>
    </div>
    {% if report_message %}<div class="notice">{{ report_message }}</div>{% endif %}
  </main>
  <div id="toast" class="toast">Result copied</div>
  <script>
    async function copyResult(){
      const text=document.getElementById('copyText').value;
      try{await navigator.clipboard.writeText(text)}catch(e){
        const area=document.createElement('textarea');area.value=text;document.body.appendChild(area);area.select();document.execCommand('copy');area.remove();
      }
      const toast=document.getElementById('toast');toast.classList.add('show');setTimeout(()=>toast.classList.remove('show'),1800);
    }
  </script>
</body>
</html>
"""


@app.post("/report")
def report():
    url = request.form.get("url", "").strip()
    if url:
        database.report_url(url)
        return render_template("index.html", text="", result=None, scanned_url="", report_message="Report saved locally.")
    return render_template("index.html", text="", result=None, scanned_url="", report_message="No URL to report.")


@app.route("/", methods=["GET", "POST"])
def index():
    text = ""
    result = None
    scanned_url = ""
    if request.method == "POST":
        text = request.form.get("text", "").strip()
        links = extract_links(text)
        # Keep the web interface simple: report the first extracted link.
        scanned_url = links[0] if links else text.split()[0].rstrip(".,!?;)") if text.split() else ""
        if scanned_url:
            result = analyze_url(scanned_url)
            database.save_scan(
                scanned_url,
                result["score"],
                result["label"],
                result["reasons"],
                result.get("api_status", "not_checked"),
            )
    return render_template("index.html", text=text, result=result, scanned_url=scanned_url, report_message=None)


if __name__ == "__main__":
    # Binding to all interfaces lets VS Code port forwarding and local/LAN
    # browsers reach the development server. Loopback-only is not reliable
    # for remote development sessions.
    app.run(host="0.0.0.0", port=5000, debug=False)
