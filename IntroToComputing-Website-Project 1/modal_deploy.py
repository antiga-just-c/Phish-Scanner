import modal

# Bake application files, models/, and dataset/processed/ directly into the image
# so enable_memory_snapshot=True captures the loaded Random Forest model cleanly.
image = (
    modal.Image.debian_slim(python_version="3.12")
    .pip_install_from_requirements("requirements.txt")
    .add_local_dir(
        ".",
        remote_path="/root/app",
        copy=True,
        ignore=[
            "venv",
            ".venv",
            "__pycache__",
            ".git",
            "*.pyc",
            ".DS_Store",
        ],
    )
)

app = modal.App("phish-detector-backend", image=image)


@app.function(
    cpu=2.0,
    memory=2048,
    scaledown_window=300,
    enable_memory_snapshot=True,
)
@modal.concurrent(max_inputs=20)
@modal.wsgi_app()
def flask_entrypoint():
    import os
    import sys
    from werkzeug.middleware.proxy_fix import ProxyFix

    os.chdir("/root/app")
    if "/root/app" not in sys.path:
        sys.path.insert(0, "/root/app")

    # Pre-load predictor and random_forest_v3.joblib during snapshot initialization
    import predictor  # noqa: F401
    from Wapp import app as flask_app

    # Required so Flask session cookies and url_for() work behind Modal's HTTPS proxy
    flask_app.wsgi_app = ProxyFix(flask_app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    flask_app.config.update(
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

    return flask_app