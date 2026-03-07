"""Framework-agnostic middleware helpers for payload protection."""

from __future__ import annotations

import inspect
from functools import wraps
from typing import Any, Callable, TypeVar, cast, overload

from .exceptions import PayloadValidationError
from .models import ValidationResult
from .validator import PayloadValidator

F = TypeVar("F", bound=Callable[..., Any])


class SentinelMiddleware:
    """Simple middleware adapter around PayloadValidator."""

    def __init__(self, validator: PayloadValidator | None = None) -> None:
        self._validator = validator if validator is not None else PayloadValidator()

    @property
    def validator(self) -> PayloadValidator:
        return self._validator

    def process(self, payload: object) -> ValidationResult:
        return self._validator.validate(payload)

    def process_or_raise(self, payload: object) -> object:
        result = self.process(payload)
        if result.blocked:
            raise PayloadValidationError(result)
        return result.sanitized_payload


def _prepare_call_arguments(
    signature: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    payload_arg: str,
    middleware: SentinelMiddleware,
) -> tuple[tuple[Any, ...], dict[str, Any]]:
    bound = signature.bind_partial(*args, **kwargs)
    if payload_arg not in bound.arguments:
        raise KeyError(
            f"Argument '{payload_arg}' not found in call to protected function. "
            "Provide payload through that argument name or adjust payload_arg."
        )

    result = middleware.process(bound.arguments[payload_arg])
    if result.blocked:
        raise PayloadValidationError(result)

    bound.arguments[payload_arg] = result.sanitized_payload
    return (bound.args, bound.kwargs)


@overload
def protect_payload(
    func: F,
    *,
    payload_arg: str = "payload",
    validator: PayloadValidator | None = None,
) -> F:
    ...


@overload
def protect_payload(
    *,
    payload_arg: str = "payload",
    validator: PayloadValidator | None = None,
) -> Callable[[F], F]:
    ...


def protect_payload(
    func: F | None = None,
    *,
    payload_arg: str = "payload",
    validator: PayloadValidator | None = None,
) -> F | Callable[[F], F]:
    """Decorator that validates/sanitizes a payload argument before execution."""
    middleware = SentinelMiddleware(validator=validator)

    def decorator(inner: F) -> F:
        signature = inspect.signature(inner)

        if inspect.iscoroutinefunction(inner):

            @wraps(inner)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                new_args, new_kwargs = _prepare_call_arguments(
                    signature=signature,
                    args=args,
                    kwargs=kwargs,
                    payload_arg=payload_arg,
                    middleware=middleware,
                )
                return await inner(*new_args, **new_kwargs)

            return cast(F, async_wrapper)

        @wraps(inner)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            new_args, new_kwargs = _prepare_call_arguments(
                signature=signature,
                args=args,
                kwargs=kwargs,
                payload_arg=payload_arg,
                middleware=middleware,
            )
            return inner(*new_args, **new_kwargs)

        return cast(F, sync_wrapper)

    if func is None:
        return decorator
    return decorator(func)
