#!/usr/bin/env python3
"""Start the one-page TrustedLink demonstration with one command.

    python demo.py               # real Smart-ID DEMO, SK DEMO TSA/OCSP, Estonian TEST trusted list
    python demo.py --simulated   # everything simulated locally, no network needed

It starts two separate processes and opens the browser:
  * TrustedLink on http://127.0.0.1:8000 (page: /demo), SQLite database var/demo.db
  * the independent verifier on http://127.0.0.1:8001 (no access to the database)

No PostgreSQL is needed. Stop with Ctrl+C. Never use this configuration in production.
"""
import argparse
import os
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> int:
    parser = argparse.ArgumentParser(description="TrustedLink one-page demo")
    parser.add_argument("--simulated", action="store_true", help="simulate Smart-ID, TSA, OCSP and trusted list")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8000)))
    parser.add_argument("--verifier-port", type=int, default=8001)
    parser.add_argument("--fresh", action="store_true", help="start with an empty demo database")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--host", default="127.0.0.1", help="0.0.0.0 to serve publicly")
    parser.add_argument("--public-url", default=os.environ.get("RENDER_EXTERNAL_URL"),
                        help="public base URL of the service (default: http://127.0.0.1:PORT)")
    parser.add_argument("--verifier-url", default=os.environ.get("DEMO_VERIFIER_URL"),
                        help="use a verifier that runs elsewhere instead of starting one here")
    args = parser.parse_args()

    var = ROOT / "var"
    var.mkdir(exist_ok=True)
    if args.fresh:
        for name in ("demo.db", "verifier"):
            path = var / name
            if path.is_file():
                path.unlink()
            elif path.is_dir():
                for child in path.iterdir():
                    child.unlink()
    base = (args.public_url or f"http://127.0.0.1:{args.port}").rstrip("/")
    verifier_url = (args.verifier_url or f"http://127.0.0.1:{args.verifier_port}").rstrip("/")
    os.environ.update({
        "DATABASE_URL": f"sqlite:///{var / 'demo.db'}",
        "PUBLIC_BASE_URL": base,
        "DEMO_MODE": "true",
        "DEMO_PROVIDER": "simulated" if args.simulated else "smart_id",
        "DEMO_VERIFIER_URL": verifier_url,
        "LOG_SIGNING_KEY": str(var / "demo-log-key.pem"),
    })
    if args.simulated:
        os.environ["TSA_URL"] = ""
        os.environ["TRUSTED_LISTS_LOTL"] = ""
    sys.path.insert(0, str(ROOT))

    from backend.app.database.base import Base
    from backend.app.database.connection import engine
    import backend.app.models  # noqa: F401
    from backend.app.main import app  # also prepares the simulated QTSP in --simulated mode
    Base.metadata.create_all(engine)

    verifier = [sys.executable, str(ROOT / "tools" / "verifier_web.py"), "--port", str(args.verifier_port),
                "--state-dir", str(var / "verifier")]
    verifier += ["--trust-anchor", str(var / "simulated-qtsp-root.pem")] if args.simulated else ["--test-lotl"]
    process = None if args.verifier_url else subprocess.Popen(verifier, cwd=ROOT)

    if not args.no_browser:
        threading.Thread(target=lambda: (time.sleep(2), webbrowser.open(f"{base}/demo")), daemon=True).start()
    print(f"\n  TrustedLink demo:      {base}/demo\n  Independent verifier:  {verifier_url}\n", flush=True)
    try:
        import uvicorn
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning", proxy_headers=True)
    finally:
        if process:
            process.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
