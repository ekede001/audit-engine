from fastapi import Request
from fastapi.responses import JSONResponse


class AppError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class InvalidInput(AppError):
    status_code, code = 422, "invalid_input"


class NotVerified(AppError):
    status_code, code = 404, "not_verified"


class UpstreamError(AppError):
    status_code, code = 502, "upstream_error"


class CompilationError(AppError):
    status_code, code = 422, "compilation_failed"


class AnalysisTimeout(AppError):
    status_code, code = 504, "analysis_timeout"


async def app_error_handler(_: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )
