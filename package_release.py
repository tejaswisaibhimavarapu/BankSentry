"""Build a BankSentry source archive from an explicit release manifest."""

import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parent
FILES = (
    ".dockerignore", ".env.example", ".github/workflows/ci.yml", ".gitignore",
    "Dockerfile", "README.md", "app.py", "attachment_policy.py", "demo.py", "gif_provider.py",
    "docker-compose.yml", "model_utils.py", "ordinary_formats.py", "package.json", "package-lock.json", "package_release.py", "pytest.ini", "requirements.txt", "train_model.py",
    "docs/ARCHITECTURE.md", "docs/chat-inspection.png", "docs/chat-photo.png",
    "docs/decision-log.png", "docs/DEMO_GUIDE.md", "docs/MODEL_EVALUATION.md", "docs/README.md", "docs/SECURITY.md",
    "model/apk_random_forest.joblib", "model/grouped_evaluation.json",
    "static/app.js", "static/message-actions.js", "static/icon.svg", "static/manifest.json", "static/service-worker.js", "static/style.css",
    "static/emoji/en.json", "static/emoji/README.md", "static/emoji/EMOJIBASE-LICENSE.txt", "static/emoji/UNICODE-LICENSE.txt",
    "static/composer-picker.js", "static/gifs/README.md", "static/gifs/wave.gif", "static/gifs/celebrate.gif",
    "static/gifs/heart.gif", "static/gifs/laugh.gif", "static/gifs/happy.gif", "static/gifs/thanks.gif", "static/gifs/sad.gif",
    "templates/index.html", "tests/browser/attachment-picker.cjs", "tests/browser/server.py",
    "tests/fixtures/Androguard-LICENSE.txt", "tests/fixtures/blue-frame.mp4", "tests/fixtures/blue-frame.webm",
    "tests/fixtures/README.md", "tests/fixtures/androguard-TestActivity.apk", "tests/test_security.py",
)


def package(output):
    paths = [ROOT / member for member in FILES]
    for source in paths:
        if not source.is_file() or source.resolve() != source:
            raise ValueError(f"Release input must be a regular repository file: {source.relative_to(ROOT)}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
        for source in paths:
            archive.write(source, source.relative_to(ROOT).as_posix())
    print(f"{output} contains {len(paths)} release files.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    package(parser.parse_args().output)
