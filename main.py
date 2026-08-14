import os
from datetime import datetime, timedelta, timezone
import bcrypt
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, status
import jwt
from pydantic import BaseModel

# 1. Tải biến môi trường từ file .env TRƯỚC TIÊN
load_dotenv()

# 2. Đọc Secret_key từ file .env
SECRET_KEY = os.getenv("SECRET_KEY", "fallback_secret_key")
ALGORITHM = "HS256"

app = FastAPI(title="DevConnect Authentication System")

# Giả lập Database lưu thông tin người dùng trong bộ nhớ RAM
FAKE_USER_DB = {}

# Model nhận dữ liệu từ Client
class RegisterRequest(BaseModel):
    username: str
    password: str


class LoginRequest(BaseModel):
    username: str
    password: str


# --- PHẦN 1: ĐĂNG KÝ TÀI KHOẢN ---
@app.post("/api/register", status_code=status.HTTP_201_CREATED, summary="1. Đăng ký tài khoản")
def register(data: RegisterRequest):
    # 1. Kiểm tra xem username đã tồn tại chưa
    if data.username in FAKE_USER_DB:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username đã tồn tại trên hệ thống!"
        )
    
    # 2. Tạo muối (salt) và hash mật khẩu bằng bcrypt
    salt = bcrypt.gensalt()
    hashed_bytes = bcrypt.hashpw(data.password.encode("utf-8"), salt)
    hashed_str = hashed_bytes.decode("utf-8")

    # 3. Lưu vào Database
    FAKE_USER_DB[data.username] = hashed_str

    return {
        "message": "Đăng ký tài khoản thành công!",
        "username": data.username
    }


# --- HÀM TẠO ACCESS TOKEN CHUẨN (sub, iat, exp 30 phút) ---
def create_access_token(username: str) -> str:
    now_utc = datetime.now(timezone.utc)
    expire_utc = now_utc + timedelta(minutes=30)  # Đã sửa thành timedelta
    
    payload = {
        "sub": username,
        "iat": int(now_utc.timestamp()),
        "exp": int(expire_utc.timestamp())
    } 
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token 


# --- PHẦN 2 & 3: ĐĂNG NHẬP & CẤP JWT ---
@app.post("/api/login", summary="2 & 3. Đăng nhập & Cấp phát JWT")
def login(data: LoginRequest):
    # B1: Kiểm tra username có trong DB không 
    user_hashed_pw = FAKE_USER_DB.get(data.username)
    if not user_hashed_pw:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password"
        )

    # B2: Dùng bcrypt.checkpw để so sánh mật khẩu
    is_password_valid = bcrypt.checkpw(
        data.password.encode("utf-8"),
        user_hashed_pw.encode("utf-8")
    ) 
    
    if not is_password_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password"
        )

    # B3: Tạo jwt access token 
    access_token = create_access_token(data.username)
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "message": "Đăng nhập thành công!"
    }