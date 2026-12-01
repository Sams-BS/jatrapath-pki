# The Jatrapath website app (Flask + pyHanko). nginx sits in front of it.
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# Run as a normal user (uid 1000 = your WSL user), never as root
RUN useradd -u 1000 -m app && mkdir -p /data/inbox && chown app /data/inbox
USER app
EXPOSE 5000
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--access-logfile", "-", "app:app"]
