
from dotenv import load_dotenv
from datetime import datetime, timedelta
import os
from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
import secrets
import hmac
import hashlib
from pydantic import BaseModel, Field
from app.database import engine, Base, get_db
from app.models import User, UserRole , OTPCode
from app.schemas import (
    UserCreate,
    UserLogin,
    UserResponse,
    UserUpdate,
    PasswordChange,
    Token,
    OTPVerify
)
from app.security import (
    hash_password,
    verify_password,
    create_access_token
)
from app.dependencies import get_current_user, get_admin_user

load_dotenv()

OTP_SECRET = os.getenv("OTP_SECRET")

if not OTP_SECRET:
    raise ValueError("OTP_SECRET is missing from .env")
if len(OTP_SECRET) < 32:
    raise ValueError("OTP_SECRET must be at least 32 characters")

def generate_otp():
    return str(secrets.randbelow(900000) + 100000)


def hash_otp(otp: str):
    return hmac.new(
        OTP_SECRET.encode(),
        otp.encode(),
        hashlib.sha256
    ).hexdigest()
def get_otp_expiry():
    return datetime.utcnow() + timedelta(minutes=5)


Base.metadata.create_all(bind=engine)


app = FastAPI(
    title="Authentication and Authorization System",
    description="Secure FastAPI Login System with JWT and Role-Based Access",
    version="1.0.0"
)



@app.get("/")
def home():

    return {
        "message": "Authentication System API is running"
    }

@app.post("/api/verify-otp")
def verify_otp(
    data: OTPVerify,
    db: Session = Depends(get_db)
):
    
    user = db.query(User).filter(
        User.id == data.user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if user.is_verified:
        raise HTTPException(
            status_code=400,
            detail="Account already verified"
        )


    otp_record = db.query(OTPCode).filter(
        OTPCode.user_id == user.id,
        OTPCode.is_used == False
    ).order_by(
        OTPCode.created_at.desc()
    ).first()

    if not otp_record:
        raise HTTPException(
            status_code=400,
            detail="OTP not found. Request a new OTP."
        )

    
    if datetime.utcnow() > otp_record.expires_at:
        raise HTTPException(
            status_code=400,
            detail="OTP expired"
        )

   
    if otp_record.attempts >= 5:
        raise HTTPException(
            status_code=429,
            detail="Too many incorrect attempts"
        )

  
    submitted_hash = hash_otp(data.otp)

    if not hmac.compare_digest(
        submitted_hash,
        otp_record.otp_hash
    ):
        otp_record.attempts += 1
        if otp_record.attempts >= 5:
            otp_record.is_used = True
        db.commit()

        raise HTTPException(
            status_code=400,
            detail="Invalid OTP"
        )

    
    otp_record.is_used = True
    db.query(OTPCode).filter(
        OTPCode.user_id == user.id,
        OTPCode.is_used == False
    ).update(
        {"is_used": True},
        synchronize_session=False
    )

 
    user.is_verified = True

    db.commit()

    return {
        "message": "OTP verified successfully",
        "verified": True
    }


@app.post(
    "/api/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED
)
def register(
    user: UserCreate,
    db: Session = Depends(get_db)
):

    existing_user = db.query(User).filter(
        User.email == user.email
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=400,
            detail="Email already registered"
        )

    existing_phone = db.query(User).filter(
        User.phone_number == user.phone_number
    ).first()
    if existing_phone:
        raise HTTPException(
            status_code=400,
            detail="Phone number already registered"
        )

    new_user = User(
        name=user.name,
        email=user.email,
        phone_number=user.phone_number,
        hashed_password=hash_password(user.password),
        role=UserRole.user
    )

    db.add(new_user)
    try:
        db.commit()
        db.refresh(new_user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Email or phone number already registered"
        )

    otp = generate_otp()

    otp_record = OTPCode(
        user_id=new_user.id,
        otp_hash=hash_otp(otp),
        expires_at=get_otp_expiry()
    )

    db.add(otp_record)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Could not create verification code"
        )

    if os.getenv("ENVIRONMENT", "development").lower() == "development":
        if os.getenv("ENVIRONMENT", "development").lower() == "development":
            print(f"Development OTP for {user.email}: {otp}")

    return new_user




@app.post("/api/login", response_model=Token)
def login(
    user: UserLogin,
    db: Session = Depends(get_db)
):

    db_user = db.query(User).filter(
        User.email == user.email
    ).first()


    if not db_user or not verify_password(
        user.password,
        db_user.hashed_password
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    if not db_user.is_verified:
        raise HTTPException(
            status_code=403,
            detail="Please verify your OTP before logging in"
        )

    if not db_user.is_active:
        raise HTTPException(
            status_code=403,
            detail="Account is inactive"
        )

    access_token = create_access_token(
        data={"sub": str(db_user.id)}
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }



@app.get("/api/me", response_model=UserResponse)
def get_profile(
    current_user: User = Depends(get_current_user)
):

    return current_user




@app.put("/api/me", response_model=UserResponse)
def update_profile(
    user_data: UserUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):

    if user_data.name is not None:
        current_user.name = user_data.name

    db.commit()
    db.refresh(current_user)

    return current_user

@app.post("/api/resend-otp")
def resend_otp(
    user_id: int,
    db: Session = Depends(get_db)
):
  
    user = db.query(User).filter(
        User.id == user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if user.is_verified:
        raise HTTPException(
            status_code=400,
            detail="Account is already verified"
        )

    now = datetime.utcnow()

    
    latest_otp = db.query(OTPCode).filter(
        OTPCode.user_id == user.id
    ).order_by(
        OTPCode.created_at.desc()
    ).first()

    
    if latest_otp:
        elapsed = (now - latest_otp.created_at).total_seconds()

        if elapsed < 60:
            remaining = int(60 - elapsed)

            raise HTTPException(
                status_code=429,
                detail=f"Please wait {remaining} seconds"
            )

    
    one_hour_ago = now - timedelta(hours=1)

    recent_count = db.query(OTPCode).filter(
        OTPCode.user_id == user.id,
        OTPCode.created_at >= one_hour_ago
    ).count()

    if recent_count >= 5:
        raise HTTPException(
            status_code=429,
            detail="OTP request limit reached. Try again later."
        )

    
    db.query(OTPCode).filter(
        OTPCode.user_id == user.id,
        OTPCode.is_used == False
    ).update(
        {"is_used": True},
        synchronize_session=False
    )

    
    otp = generate_otp()

    new_otp = OTPCode(
        user_id=user.id,
        otp_hash=hash_otp(otp),
        expires_at=get_otp_expiry()
    )

    db.add(new_otp)
    db.commit()

    print(f"Development OTP for {user.email}: {otp}")

    return {
        "message": "New OTP generated successfully"
    }



@app.put("/api/change-password")
def change_password(
    data: PasswordChange,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):

    if not verify_password(
        data.old_password,
        current_user.hashed_password
    ):
        raise HTTPException(
            status_code=400,
            detail="Incorrect old password"
        )

    if data.old_password == data.new_password:
        raise HTTPException(
            status_code=400,
            detail="New password must be different"
        )

    current_user.hashed_password = hash_password(
        data.new_password
    )

    db.commit()

    return {
        "message": "Password changed successfully"
    }




@app.get("/api/admin/dashboard")
def admin_dashboard(
    admin: User = Depends(get_admin_user)
):

    return {
        "message": "Welcome to Admin Dashboard",
        "admin_id": admin.id,
        "admin_name": admin.name,
        "role": admin.role.value
    }




@app.get(
    "/api/admin/users",
    response_model=list[UserResponse]
)
def get_all_users(
    db: Session = Depends(get_db),
    admin: User = Depends(get_admin_user)
):

    users = db.query(User).all()

    return users




@app.get(
    "/api/admin/users/{user_id}",
    response_model=UserResponse
)
def get_single_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(get_admin_user)
):

    user = db.query(User).filter(
        User.id == user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    return user





@app.delete("/api/admin/users/{user_id}")
def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(get_admin_user)
):

    user = db.query(User).filter(
        User.id == user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if user.id == admin.id:
        raise HTTPException(
            status_code=400,
            detail="You cannot delete your own account"
        )

    if user.role == UserRole.admin:
        raise HTTPException(
            status_code=403,
            detail="Cannot delete another admin through this endpoint"
        )

    db.query(OTPCode).filter(
        OTPCode.user_id == user.id
    ).delete(
        synchronize_session=False
    )
    db.delete(user)
    db.commit()

    return {
        "message": "User deleted successfully"
    }




@app.patch("/api/admin/users/{user_id}/deactivate")
def deactivate_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(get_admin_user)
):

    user = db.query(User).filter(
        User.id == user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if user.id == admin.id:
        raise HTTPException(
            status_code=400,
            detail="Cannot deactivate your own account"
        )

    if user.role == UserRole.admin:
        raise HTTPException(
            status_code=403,
            detail="Cannot deactivate another admin"
        )

    user.is_active = False

    db.commit()

    return {
        "message": "User account deactivated"
    }
