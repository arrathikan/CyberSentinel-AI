"""Read one bounded multipart upload without spooling uploaded content."""

import asyncio
import re

from fastapi import HTTPException, Request
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import parse_options_header
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect


async def read_upload(
    request: Request, max_bytes: int, label: str, extensions: tuple[str, ...]
) -> tuple[str, bytes]:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "multipart/form-data"
    ):
        raise HTTPException(415, f"Upload a {label} file using multipart/form-data.")

    # Bound the entire envelope before Starlette can spool any uploaded file.
    envelope_limit = max_bytes + 16_384
    content_length = request.headers.get("content-length")
    if content_length is not None:
        if not re.fullmatch(r"[0-9]{1,10}", content_length):
            raise HTTPException(400, f"Invalid {label} request length.")
        if int(content_length) > envelope_limit:
            raise HTTPException(413, f"{label} request exceeds the upload limit.")
    body = bytearray()
    try:
        async with asyncio.timeout(15):
            async for chunk in request.stream():
                if len(body) + len(chunk) > envelope_limit:
                    raise HTTPException(
                        413, f"{label} request exceeds the upload limit."
                    )
                body.extend(chunk)
    except TimeoutError as exc:
        raise HTTPException(408, f"{label} upload timed out.") from exc
    except ClientDisconnect as exc:
        raise HTTPException(400, f"{label} upload was interrupted.") from exc

    _, options = parse_options_header(request.headers["content-type"])
    boundary = options.get(b"boundary", b"")
    if not 1 <= len(boundary) <= 70 or not body.rstrip(b"\r\n").endswith(
        b"--" + boundary + b"--"
    ):
        raise HTTPException(400, f"Incomplete or invalid multipart {label} upload.")

    async def bounded_body():
        yield bytes(body)

    parser = MultiPartParser(request.headers, bounded_body(), max_files=1, max_fields=0)
    # The envelope is already bounded. Keep the parser's file buffer in memory.
    parser.max_file_size = envelope_limit
    try:
        form = await parser.parse()
    except (MultiPartException, MultipartParseError) as exc:
        raise HTTPException(400, f"Invalid multipart {label} upload.") from exc
    try:
        upload = form.get("file")
        if not isinstance(upload, UploadFile):
            raise HTTPException(422, "Use the multipart file field named file.")
        filename = (upload.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
        lowered = filename.lower()
        extension = next(
            (suffix for suffix in extensions if lowered.endswith(suffix)), None
        )
        if extension is None:
            if extensions == (".csv",):
                raise HTTPException(415, "Only .csv files are supported.")
            raise HTTPException(
                415, f"Supported file extensions: {', '.join(extensions)}."
            )
        raw = await upload.read(max_bytes + 1)
    finally:
        await form.close()
    if len(raw) > max_bytes:
        raise HTTPException(413, f"{label} file exceeds the upload limit.")
    stem = filename[: -len(extension)]
    safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", stem).strip("._-")[
        : 120 - len(extension)
    ]
    return f"{safe_name or 'upload'}{extension}", raw
