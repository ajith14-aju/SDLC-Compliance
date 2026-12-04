"""Bounded, authenticated GitHub App webhook intake. @req REQ-031"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Request, Response

from app.connectors.github_app import (
    EventDispatcher,
    GitHubAppWebhookVerifier,
    GitHubEventMapper,
    WebhookError,
    WebhookInbox,
    WebhookReplayConflict,
    WebhookSignatureError,
)


def create_github_webhook_router(
    verifier: GitHubAppWebhookVerifier,
    inbox: WebhookInbox,
    dispatcher: EventDispatcher,
    mapper: GitHubEventMapper | None = None,
) -> APIRouter:
    """Create the unauthenticated-signature but HMAC-authenticated GitHub entry point."""
    router = APIRouter(prefix="/webhooks", tags=["github-app"])
    event_mapper = mapper or GitHubEventMapper()

    @router.post("/github", status_code=202)
    async def receive_github_delivery(
        request: Request,
        response: Response,
        delivery_id: Annotated[str | None, Header(alias="X-GitHub-Delivery")] = None,
        event_name: Annotated[str | None, Header(alias="X-GitHub-Event")] = None,
        signature: Annotated[str | None, Header(alias="X-Hub-Signature-256")] = None,
    ) -> dict[str, object]:
        """Verify raw body before decoding; dispatch each delivery ID no more than once."""
        declared_length = request.headers.get("content-length")
        if declared_length is not None:
            try:
                if int(declared_length) > verifier.max_payload_bytes:
                    raise HTTPException(status_code=413, detail="webhook payload too large")
            except ValueError as error:
                raise HTTPException(status_code=400, detail="invalid content length") from error

        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > verifier.max_payload_bytes:
                raise HTTPException(status_code=413, detail="webhook payload too large")
            chunks.append(chunk)
        body = b"".join(chunks)
        if delivery_id is None or event_name is None or signature is None:
            raise HTTPException(
                status_code=401, detail="GitHub webhook authentication headers required"
            )
        try:
            verified = verifier.verify(
                delivery_id=delivery_id,
                event_name=event_name,
                signature=signature,
                body=body,
            )
            event = event_mapper.map(
                verified.delivery_id,
                verified.event_name,
                verified.payload,
            )
            delivery, created = inbox.receive(
                verified.delivery_id,
                verified.payload_sha256,
                event,
            )
        except WebhookError as error:
            status = (
                409
                if isinstance(error, WebhookReplayConflict)
                else (401 if isinstance(error, WebhookSignatureError) else 422)
            )
            raise HTTPException(status_code=status, detail=str(error)) from error

        if delivery.state == "completed":
            response.headers["X-GitHub-Delivery-Status"] = "duplicate"
            return {"delivery_id": delivery_id, "queued": False, "duplicate": True}
        if not inbox.claim(delivery_id):
            response.headers["X-GitHub-Delivery-Status"] = "in-flight"
            return {"delivery_id": delivery_id, "queued": False, "duplicate": not created}
        try:
            if event is not None:
                dispatcher.submit(event)
            inbox.complete(delivery_id)
        except (OSError, RuntimeError, ValueError) as error:
            inbox.release(delivery_id)
            raise HTTPException(
                status_code=503, detail="orchestrator intake unavailable"
            ) from error
        response.headers["X-GitHub-Delivery-Status"] = "accepted"
        return {
            "delivery_id": delivery_id,
            "queued": event is not None,
            "duplicate": not created,
        }

    return router
