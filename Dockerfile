FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BANKSENTRY_HOST=0.0.0.0 \
    BANKSENTRY_DATABASE=/data/state/banksentry.db \
    BANKSENTRY_UPLOAD_FOLDER=/data/state/attachments

WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && useradd --system --user-group banksentry \
    && install -d -o banksentry -g banksentry /data/state

COPY app.py gif_provider.py attachment_policy.py model_utils.py ordinary_formats.py ./
COPY static/ static/
COPY templates/index.html templates/
COPY model/apk_random_forest.joblib model/
USER banksentry
EXPOSE 5000
ENTRYPOINT ["python", "app.py"]
