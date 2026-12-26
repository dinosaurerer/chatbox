from pydantic import BaseModel
from datetime import datetime
from typing import Optional


class Message(BaseModel):
    id: int
    content: str
    message_type: str
    file_path: Optional[str] = None
    file_name: Optional[str] = None
    file_size: Optional[int] = None
    created_at: str
    user_id: Optional[int] = None
    visibility: str = "public"
    username: Optional[str] = None


class MessageCreate(BaseModel):
    content: str
    message_type: str
    file_path: Optional[str] = None
    file_name: Optional[str] = None
    file_size: Optional[int] = None
    visibility: str = "public"


class WebSocketMessage(BaseModel):
    type: str
    content: str
    file_path: Optional[str] = None
    file_name: Optional[str] = None
    file_size: Optional[int] = None
    visibility: str = "public"
