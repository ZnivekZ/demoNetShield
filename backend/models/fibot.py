"""Investigaciones privadas y turnos reproducibles de Fibot."""
from datetime import datetime, timezone

from sqlalchemy import Boolean, JSON, Float, ForeignKey, Index, LargeBinary, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from database import Base


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class FibotChat(Base):
    __tablename__ = "fibot_chats"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    title: Mapped[str] = mapped_column(String(100))
    created: Mapped[str] = mapped_column(default=now_iso)
    deleting: Mapped[bool] = mapped_column(Boolean, default=False)


class FibotTurn(Base):
    __tablename__ = "fibot_turns"
    __table_args__ = (
        Index("fibot_one_running", "chat_id", unique=True, sqlite_where=text("status = 'running'"),
              postgresql_where=text("status = 'running'")),
        Index("fibot_request", "chat_id", "request_id", unique=True),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    chat_id: Mapped[int] = mapped_column(ForeignKey("fibot_chats.id"), index=True)
    request_id: Mapped[str] = mapped_column(String(64))
    created: Mapped[str] = mapped_column(default=now_iso)
    agents: Mapped[list] = mapped_column(JSON)
    investigation: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    scope_info: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    prompt: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(default="running")
    answer: Mapped[str] = mapped_column(Text, default="")
    rating: Mapped[str | None] = mapped_column(String(4))
    steps: Mapped[list] = mapped_column(JSON, default=list)
    results: Mapped[list] = mapped_column(JSON, default=list)


class FibotView(Base):
    __tablename__ = "fibot_views"
    __table_args__ = (Index("fibot_view_result", "turn_id", "result_index", unique=True),)
    id: Mapped[int] = mapped_column(primary_key=True)
    turn_id: Mapped[int] = mapped_column(ForeignKey("fibot_turns.id"))
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    result_index: Mapped[int]
    title: Mapped[str] = mapped_column(String(140))


class FibotFeedback(Base):
    __tablename__ = "fibot_feedback"
    __table_args__ = (Index("fibot_feedback_user_turn", "turn_id", "user_id", unique=True),)
    id: Mapped[int] = mapped_column(primary_key=True)
    turn_id: Mapped[int] = mapped_column(ForeignKey("fibot_turns.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    rating: Mapped[str] = mapped_column(String(4))
    reason: Mapped[str | None] = mapped_column(String(40))
    comment: Mapped[str] = mapped_column(Text, default="")
    review_status: Mapped[str] = mapped_column(String(30), default="pendiente")
    review_note: Mapped[str] = mapped_column(Text, default="")
    updated: Mapped[str] = mapped_column(default=now_iso)


class FibotProviderUsage(Base):
    __tablename__ = "fibot_provider_usage"
    id: Mapped[int] = mapped_column(primary_key=True)
    day: Mapped[str] = mapped_column(String(10), index=True)
    model: Mapped[str] = mapped_column(String(100))
    purpose: Mapped[str] = mapped_column(String(30))
    reserved_neurons: Mapped[float] = mapped_column(Float)
    calculated_neurons: Mapped[float | None] = mapped_column(Float, nullable=True)
    input_tokens: Mapped[int | None]
    output_tokens: Mapped[int | None]
    status: Mapped[str] = mapped_column(String(20), default="reservado")
    created: Mapped[str] = mapped_column(default=now_iso)


class FibotAttachment(Base):
    __tablename__ = "fibot_attachments"
    id: Mapped[int] = mapped_column(primary_key=True)
    turn_id: Mapped[int] = mapped_column(ForeignKey("fibot_turns.id"), index=True)
    filename: Mapped[str] = mapped_column(String(160))
    mime: Mapped[str] = mapped_column(String(32))
    content: Mapped[bytes] = mapped_column(LargeBinary)
    extracted_text: Mapped[str] = mapped_column(Text, default="")
    created: Mapped[str] = mapped_column(default=now_iso)


class FibotMemory(Base):
    __tablename__ = "fibot_memory"
    turn_id: Mapped[int] = mapped_column(ForeignKey("fibot_turns.id"), primary_key=True)
    chat_id: Mapped[int] = mapped_column(index=True)
    created: Mapped[str] = mapped_column(index=True)
    question_normalized: Mapped[str] = mapped_column(Text)
    agents: Mapped[list] = mapped_column(JSON)
    ip_refs: Mapped[list] = mapped_column(JSON, default=list)
    facts: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20))


class FibotInventory(Base):
    """Last complete server inventory. Never replaced with an empty or failed response."""
    __tablename__ = "fibot_inventory"
    id: Mapped[int] = mapped_column(primary_key=True)
    fetched: Mapped[str] = mapped_column(String(40))
    records: Mapped[list] = mapped_column(JSON)
    warnings: Mapped[list] = mapped_column(JSON, default=list)


class FibotPreference(Base):
    __tablename__ = "fibot_preferences"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    detail: Mapped[str] = mapped_column(String(16), default="normal")
    suggestions: Mapped[bool] = mapped_column(Boolean, default=True)
