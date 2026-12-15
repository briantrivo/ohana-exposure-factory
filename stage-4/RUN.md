# Running Stage 4 Service

## Build
```bash
docker build -t exposure-stage-4 .
```

## Run
```bash
docker run -d -p 8000:8000 -e PORT=8000 -v exposure-data:/data exposure-stage-4
```
