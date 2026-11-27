"""Investigaciones privadas y turnos reproducibles de Fibot."""
from datetime import datetime, timezone

from sqlalchemy import JSON, Float, ForeignKey, Index, String, Text, text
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
    input_tokens: Mapped[int | None]
    output_tokens: Mapped[int | None]
    status: Mapped[str] = mapped_column(String(20), default="reservado")
    created: Mapped[str] = mapped_column(default=now_iso)
