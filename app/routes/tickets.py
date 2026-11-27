from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from app.auth import get_current_user
from app.db import execute, query, query_one
from app.detection import detect
from app.logging_utils import log_event
from app.metrics import record_suspicious
from app.templates import render

router = APIRouter()


def get_ticket_or_403(user, ticket_id: int):
    """Load a ticket and enforce object-level authorization.

    A normal user may only touch their own tickets; agents and admins may
    access every ticket.  Every ticket route goes through this helper so the
    rule cannot be forgotten in one place.
    """
    ticket = query_one(
        "SELECT t.*, u.username AS owner FROM tickets t "
        "JOIN users u ON u.id = t.owner_id WHERE t.id = %s",
        (ticket_id,),
    )
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")
    if user["role"] == "user" and ticket["owner_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="Forbidden")
    return ticket


@router.get("/tickets")
def list_tickets(request: Request, q: str = ""):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)

    # V1 fixed: parameterised query.  User input is never concatenated into
    # the SQL string.
    term = f"%{q}%"
    sql = (
        "SELECT t.*, u.username AS owner FROM tickets t "
        "JOIN users u ON u.id = t.owner_id "
        "WHERE (t.subject ILIKE %s OR t.body ILIKE %s)"
    )
    params = [term, term]
    if user["role"] == "user":
        sql += " AND t.owner_id = %s"
        params.append(user["id"])
    sql += " ORDER BY t.id DESC"

    tickets = query(sql, tuple(params))
    return render(request, "tickets.html", tickets=tickets, q=q)


@router.get("/tickets/{ticket_id}")
def ticket_detail(request: Request, ticket_id: int):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)

    # V3 fixed: ownership enforced inside the helper.
    ticket = get_ticket_or_403(user, ticket_id)

    # Internal comments are only visible to agents and admins.
    sql = (
        "SELECT c.*, u.username AS author FROM comments c "
        "JOIN users u ON u.id = c.author_id "
        "WHERE c.ticket_id = %s"
    )
    if user["role"] == "user":
        sql += " AND c.internal = false"
    sql += " ORDER BY c.id"

    comments = query(sql, (ticket_id,))
    return render(request, "ticket_detail.html", ticket=ticket, comments=comments)


@router.post("/tickets")
def create_ticket(
    request: Request,
    subject: str = Form(...),
    body: str = Form(...),
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)

    execute(
        "INSERT INTO tickets (owner_id, subject, body) VALUES (%s, %s, %s)",
        (user["id"], subject, body),
    )
    return RedirectResponse("/tickets", status_code=303)


@router.post("/tickets/{ticket_id}/comments")
def add_comment(
    request: Request,
    ticket_id: int,
    body: str = Form(...),
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)

    # V3 fixed: only the owner (or an agent/admin) may comment.
    # V2 fixed: the body is stored raw but the template autoescapes it.
    get_ticket_or_403(user, ticket_id)

    pattern = detect(body)
    if pattern:
        record_suspicious(pattern)
        log_event(
            "security.stored_payload",
            level="warning",
            request_id=getattr(request.state, "request_id", None),
            pattern=pattern,
            ticket_id=ticket_id,
            user_id=user["id"],
        )

    execute(
        "INSERT INTO comments (ticket_id, author_id, body) VALUES (%s, %s, %s)",
        (ticket_id, user["id"], body),
    )
    return RedirectResponse(f"/tickets/{ticket_id}", status_code=303)
