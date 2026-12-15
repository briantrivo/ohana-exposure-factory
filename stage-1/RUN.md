# Running Stage 1 Service

## Build
```bash
docker build -t exposure-stage-1 .
```

## Run
```bash
docker run -d -p 8000:8000 -e PORT=8000 -v exposure-data:/data exposure-stage-1
```
