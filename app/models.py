
from sqlalchemy import (
    String,
    Integer,
    Column,
    Boolean,
    Enum,
    ForeignKey,
    DateTime
)
from datetime import datetime, timezone
from app.database import Base
import enum


class UserRole(str, enum.Enum):
    user = "user"
    admin = "admin"


class User(Base):

    __tablename__ = "users"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    name = Column(
        String(100),
        nullable=False
    )

    email = Column(
        String(150),
        unique=True,
        index=True,
        nullable=False
    )

    hashed_password = Column(
        String(255),
        nullable=False
    )

    role = Column(
        Enum(UserRole),
        default=UserRole.user,
        nullable=False
    )

    is_active = Column(
        Boolean,
        default=True,
        nullable=False
    )
    phone_number = Column(String(15), unique=True, nullable=False)

    is_verified = Column(Boolean, default=False, nullable=False) 


class OTPCode(Base):

    __tablename__ = "otps"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    otp_hash = Column(
        String(255),
        nullable=False
    )

    expires_at = Column(
        DateTime,
        nullable=False
    )

    attempts = Column(
        Integer,
        default=0,
        nullable=False
    )

    is_used = Column(
        Boolean,
        default=False,
        nullable=False
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow,
        nullable=False
    )