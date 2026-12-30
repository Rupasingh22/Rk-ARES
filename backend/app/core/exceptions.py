import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.core.correlation import get_correlation_id

logger = logging.getLogger(__name__)


def _error_payload(
    status_code: int,
    message: str,
    path: str,
    details: object | None = None,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "code": status_code,
        "message": message,
        "path": path,
        "correlation_id": get_correlation_id(),
    }
    if details is not None:
        payload["details"] = details
    return {"error": payload}


def register_exception_handlers(app: FastAPI) -> None:
    """Register consistent JSON exception handlers on the FastAPI app."""

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        logger.warning(
            "HTTP %s on %s %s (cid=%s): %s",
            exc.status_code,
            request.method,
            request.url.path,
            get_correlation_id(),
            exc.detail,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(exc.status_code, str(exc.detail), request.url.path),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        logger.warning(
            "Validation error on %s %s (cid=%s)",
            request.method,
            request.url.path,
            get_correlation_id(),
        )
        safe_errors = [
            {"loc": err.get("loc", ()), "msg": err.get("msg", "Invalid value"), "type": err.get("type", "")}
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content=_error_payload(
                422,
                "Request validation failed",
                request.url.path,
                details=safe_errors,
            ),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "Unhandled error on %s %s (cid=%s)",
            request.method,
            request.url.path,
            get_correlation_id(),
            exc_info=exc,
        )
        return JSONResponse(
            status_code=500,
            content=_error_payload(500, "Internal server error", request.url.path),
        )
