import asyncio, base64, binascii, os, secrets, shutil, subprocess, tempfile, time, zipfile
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from starlette.background import BackgroundTask

BASE = Path(__file__).resolve().parent
MAX_BYTES = 200 * 1024 * 1024
MAX_CLIPS = 10
PASSWORD = os.getenv("APP_PASSWORD", "")
FORMATS = "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm"
SAFE = ["-protocol_whitelist", "file", "-format_whitelist", FORMATS]
job_lock = asyncio.Lock()
recent_jobs: list[float] = []

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def authorized(request: Request) -> bool:
    try:
        kind, value = request.headers.get("authorization", "").split(" ", 1)
        password = base64.b64decode(value).decode().split(":", 1)[1]
    except (ValueError, IndexError, binascii.Error):
        return False
    return kind.lower() == "basic" and secrets.compare_digest(password.encode(), PASSWORD.encode())


async def guard(request: Request, call_next):
    # Runs before the upload body is read.
    if len(PASSWORD) < 10:
        return PlainTextResponse("Set APP_PASSWORD (10+ characters) on the server.", 503)
    if not authorized(request):
        await asyncio.sleep(1)
        return PlainTextResponse("Login required", 401, {"WWW-Authenticate": 'Basic realm="ClipMind"'})
    if request.method != "POST":
        return await call_next(request)
    if request.headers.get("x-requested-with") != "clipmind":
        return JSONResponse({"detail": "Request blocked."}, 403)
    length = request.headers.get("content-length", "")
    if not length.isdigit() or int(length) > MAX_BYTES + 1024 * 1024:
        return JSONResponse({"detail": "Video 200 MB se chhoti honi chahiye."}, 413)
    now = time.time()
    recent_jobs[:] = [t for t in recent_jobs if now - t < 3600]
    if job_lock.locked() or len(recent_jobs) >= 20:
        return JSONResponse({"detail": "Server busy hai, thodi der baad try karein."}, 429)
    async with job_lock:
        recent_jobs.append(now)
        return await call_next(request)


@app.middleware("http")
async def security(request: Request, call_next):
    if request.url.path == "/health":
        return await call_next(request)
    response = await guard(request, call_next)
    response.headers.update({
        "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                   "media-src blob:; frame-ancestors 'none'; base-uri 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000",
        "Cache-Control": "no-store",
    })
    return response


@app.get("/")
def home():
    return FileResponse(BASE / "index.html")


@app.get("/app.js")
def script():
    return FileResponse(BASE / "app.js", media_type="text/javascript")


@app.get("/health")
def health():
    return {"status": "ok"}


def make_clips(source: Path, workdir: Path, start: float, length: int, count: int) -> Path:
    try:
        probe = subprocess.run(
            ["ffprobe", "-v", "error", *SAFE, "-show_entries", "format=duration",
             "-of", "csv=p=0", str(source)], capture_output=True, text=True, timeout=30, check=True)
        total = float(probe.stdout.strip())
    except (subprocess.SubprocessError, ValueError):
        raise HTTPException(422, "Yeh valid video nahi hai.")
    if start >= total:
        raise HTTPException(400, "Start time video se bada hai.")
    archive = workdir / "clips.zip"
    deadline = time.time() + 600
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as zf:
        for i in range(count):
            begin = start + i * length
            if total - begin < 1:
                break
            clip = workdir / f"clip-{i + 1}.mp4"
            try:
                subprocess.run(
                    ["ffmpeg", "-v", "error", "-nostdin", "-ss", str(begin), *SAFE,
                     "-i", str(source), "-t", str(length), "-map", "0:v:0", "-map", "0:a:0?",
                     "-vf", "scale='min(1280,iw)':-2", "-c:v", "libx264", "-preset", "veryfast",
                     "-crf", "24", "-pix_fmt", "yuv420p", "-threads", "2", "-c:a", "aac", str(clip)],
                    capture_output=True, timeout=max(1, deadline - time.time()), check=True)
            except subprocess.TimeoutExpired:
                raise HTTPException(408, "Time zyada lag gaya. Kam ya chhoti clips try karein.")
            except subprocess.CalledProcessError:
                raise HTTPException(422, "Video process nahi ho payi.")
            zf.write(clip, clip.name)
            clip.unlink()
    return archive


@app.post("/api/clips")
async def clips(video: UploadFile = File(...), start: float = Form(0, ge=0, le=86400),
                length: int = Form(30, ge=5, le=90), count: int = Form(3, ge=1, le=MAX_CLIPS)):
    suffix = Path(video.filename or "").suffix.lower()
    if suffix not in {".mp4", ".mov", ".m4v", ".webm"}:
        raise HTTPException(400, "Sirf MP4, MOV, M4V ya WEBM.")
    workdir = Path(tempfile.mkdtemp(prefix="clipmind-"))
    try:
        source = workdir / f"input{suffix}"
        with source.open("wb") as out:
            await asyncio.to_thread(shutil.copyfileobj, video.file, out)
        if source.stat().st_size > MAX_BYTES:
            raise HTTPException(413, "Video 200 MB se badi hai.")
        archive = await asyncio.to_thread(make_clips, source, workdir, start, length, count)
    except BaseException:
        shutil.rmtree(workdir, ignore_errors=True)
        raise
    finally:
        await video.close()
    return FileResponse(archive, media_type="application/zip", filename="clips.zip",
                        background=BackgroundTask(shutil.rmtree, workdir, ignore_errors=True))
