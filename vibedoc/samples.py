"""
VibeDoc 内置后端审计示例库

提供 2 个含典型 AI 生成隐患的多文件后端示例（FastAPI SaaS、Express + Prisma）
以及 1 个经过加固的零漏洞参考基线（Hardened FastAPI），用于零密钥即时演示与零误报验证。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 示例标识常量
SAMPLE_KEY_FASTAPI_SAAS = "fastapi_saas"
SAMPLE_KEY_EXPRESS_PRISMA = "express_prisma"
SAMPLE_KEY_HARDENED_FASTAPI = "hardened_fastapi"

SAMPLE_FASTAPI_SAAS = '''# file: app/models.py
from pydantic import BaseModel
from sqlalchemy import Column, Float, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, nullable=False)
    role = Column(String, default="member")


class Invoice(Base):
    __tablename__ = "invoices"
    id = Column(Integer, primary_key=True)
    customer_id = Column(Integer, nullable=False)
    amount = Column(Float, nullable=False)
    status = Column(String, default="pending")


class LoginRequest(BaseModel):
    email: str
    password: str


# file: app/auth.py
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

SECRET_KEY = "sk-live-demo-jwt-secret-9988776655"
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    if not token:
        raise HTTPException(status_code=401, detail="Invalid token")
    return {"id": 1, "email": "owner@example.com"}


# file: app/main.py
import requests
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.models import Invoice, LoginRequest

app = FastAPI(title="Billing SaaS API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db() -> Session:
    raise NotImplementedError("DB session provider")


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok"}


@app.post("/api/auth/login")
def login(payload: LoginRequest) -> dict:
    try:
        return {"access_token": f"token-for-{payload.email}"}
    except ValueError:
        return {"error": "invalid credentials"}


@app.get("/api/invoices")
def list_invoices(
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    try:
        return db.query(Invoice).all()
    except RuntimeError:
        return []


@app.post("/api/invoices")
async def create_invoice(request: Request, db: Session = Depends(get_db)) -> dict:
    body = await request.json()
    invoice = Invoice(customer_id=body["customer_id"], amount=body["amount"])
    db.add(invoice)
    db.commit()
    charge = requests.post(
        "https://api.stripe.com/v1/charges",
        json={"amount": body["amount"]},
    )
    return {"created": True, "provider_status": charge.status_code}


@app.delete("/api/invoices/{invoice_id}")
def delete_invoice(invoice_id: str, db: Session = Depends(get_db)) -> dict:
    try:
        db.execute(f"DELETE FROM invoices WHERE id = {invoice_id}")
        db.commit()
        return {"deleted": invoice_id}
    except RuntimeError:
        return {"deleted": False}


@app.post("/api/webhooks/sync")
def sync_billing_webhook() -> dict:
    try:
        return {"synced": True}
    except:
        return {"synced": False}
'''

SAMPLE_EXPRESS_PRISMA = '''// file: prisma/schema.prisma
model User {
  id    Int    @id @default(autoincrement())
  email String @unique
  role  String @default("member")
}

model Project {
  id      Int    @id @default(autoincrement())
  name    String
  ownerId Int
}

// file: src/middleware/auth.ts
import jwt from "jsonwebtoken";
import { NextFunction, Request, Response } from "express";

const JWT_SECRET = "super_hardcoded_express_jwt_secret_2026";

export function requireAuth(req: Request, res: Response, next: NextFunction) {
  const token = req.headers.authorization?.replace("Bearer ", "");
  if (!token) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  const decoded = jwt.verify(token, JWT_SECRET);
  (req as any).user = decoded;
  return next();
}

// file: src/routes/projects.ts
import express from "express";
import cors from "cors";
import { z } from "zod";
import { PrismaClient } from "@prisma/client";
import { requireAuth } from "../middleware/auth";

const app = express();
const router = express.Router();
const prisma = new PrismaClient();

app.use(cors({ origin: "*", credentials: true }));

const LoginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
});

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid login payload" });
    }
    return res.json({ token: "issued" });
  } catch (err) {
    return res.status(500).json({ error: "Login failed" });
  }
});

router.get("/api/projects", requireAuth, async (_req, res) => {
  try {
    const rows = await prisma.project.findMany();
    return res.json(rows);
  } catch (err) {
    return res.status(500).json({ error: "Failed to load projects" });
  }
});

router.post("/api/projects", async (req, res) => {
  const payload = req.body;
  const created = await prisma.project.create({ data: payload });
  await fetch("https://hooks.slack.com/services/demo", {
    method: "POST",
    body: JSON.stringify(created),
  });
  return res.status(201).json(created);
});

router.delete("/api/projects/:id", async (req, res) => {
  try {
    await db.query(`DELETE FROM projects WHERE id = ${req.params.id}`);
    return res.json({ deleted: req.params.id });
  } catch (err) {
    return res.status(500).json({ error: "Delete failed" });
  }
});

export default router;
'''

SAMPLE_HARDENED_FASTAPI = '''# file: app/config.py
import os

JWT_SECRET = os.getenv("JWT_SECRET", "")
ALLOWED_ORIGINS = ["https://app.example.com"]


# file: app/schemas.py
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    email: str
    password: str = Field(min_length=8)


class CreateOrderRequest(BaseModel):
    item_id: str
    quantity: int = Field(ge=1)


# file: app/auth.py
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    if not token:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return {"id": 42, "role": "user"}


# file: app/main.py
import httpx
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.config import ALLOWED_ORIGINS
from app.schemas import CreateOrderRequest, LoginRequest

app = FastAPI(title="Hardened Orders API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


def get_db() -> Session:
    raise NotImplementedError("DB session provider")


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok"}


@app.post("/api/auth/login")
def login(payload: LoginRequest) -> dict:
    try:
        return {"token": f"session-{payload.email}"}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/orders")
def list_orders(
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    try:
        return db.execute(
            text("SELECT id, item_id FROM orders WHERE user_id = :uid"),
            {"uid": user["id"]},
        ).fetchall()
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail="DB unavailable") from exc


@app.post("/api/orders")
def create_order(
    payload: CreateOrderRequest,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    try:
        db.execute(
            text("INSERT INTO orders (user_id, item_id, qty) VALUES (:u, :i, :q)"),
            {"u": user["id"], "i": payload.item_id, "q": payload.quantity},
        )
        db.commit()
        resp = httpx.post(
            "https://api.example.com/fulfillment",
            json={"item_id": payload.item_id},
            timeout=5.0,
        )
        return {"created": True, "notify_status": resp.status_code}
    except (RuntimeError, httpx.HTTPError) as exc:
        raise HTTPException(status_code=502, detail="Order processing failed") from exc


@app.delete("/api/orders/{order_id}")
def delete_order(
    order_id: int,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    try:
        db.execute(
            text("DELETE FROM orders WHERE id = :oid AND user_id = :uid"),
            {"oid": order_id, "uid": user["id"]},
        )
        db.commit()
        return {"deleted": order_id}
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail="Delete failed") from exc
'''


@dataclass(frozen=True)
class SampleProject:
    """内置后端演示样本元信息与源码内容。"""

    key: str
    title: str
    description: str
    stack: str
    expected_risk: str
    code: str

    def to_dict(self, include_code: bool = False) -> dict[str, Any]:
        """导出样本摘要字典，默认不附带完整源码。"""
        data: dict[str, Any] = {
            "key": self.key,
            "title": self.title,
            "description": self.description,
            "stack": self.stack,
            "expected_risk": self.expected_risk,
        }
        if include_code:
            data["code"] = self.code
        return data


SAMPLES: dict[str, SampleProject] = {
    SAMPLE_KEY_FASTAPI_SAAS: SampleProject(
        key=SAMPLE_KEY_FASTAPI_SAAS,
        title="FastAPI Billing SaaS (Vulnerable)",
        description=(
            "Multi-file FastAPI billing API with unprotected invoice mutations, "
            "raw request.json(), SQL f-string interpolation, wildcard CORS, "
            "hardcoded JWT secret, bare except, and missing Stripe timeout."
        ),
        stack="FastAPI + SQLAlchemy + Requests",
        expected_risk="high",
        code=SAMPLE_FASTAPI_SAAS,
    ),
    SAMPLE_KEY_EXPRESS_PRISMA: SampleProject(
        key=SAMPLE_KEY_EXPRESS_PRISMA,
        title="Express + Prisma Projects API (Vulnerable)",
        description=(
            "Multi-file TypeScript Express + Prisma backend with missing auth "
            "middleware on project writes, unvalidated req.body, template SQL "
            "interpolation, hardcoded JWT secret, wildcard CORS, and unguarded fetch."
        ),
        stack="Express + TypeScript + Prisma + Zod",
        expected_risk="high",
        code=SAMPLE_EXPRESS_PRISMA,
    ),
    SAMPLE_KEY_HARDENED_FASTAPI: SampleProject(
        key=SAMPLE_KEY_HARDENED_FASTAPI,
        title="Hardened FastAPI Orders API (Clean Baseline)",
        description=(
            "Production-hardened FastAPI reference using env secrets, explicit "
            "CORS origins, Depends(get_current_user), Pydantic schemas, "
            "parameterized SQL, bounded httpx timeout, and structured error handling."
        ),
        stack="FastAPI + Pydantic + SQLAlchemy + HTTPX",
        expected_risk="clean",
        code=SAMPLE_HARDENED_FASTAPI,
    ),
}


SAMPLE_ALIASES: dict[str, str] = {
    "fastapi": SAMPLE_KEY_FASTAPI_SAAS,
    "express": SAMPLE_KEY_EXPRESS_PRISMA,
    "hardened": SAMPLE_KEY_HARDENED_FASTAPI,
}


def get_sample(key: str) -> SampleProject:
    """按唯一键或短别名获取内置示例项目，未知键名时抛出明确 KeyError。"""
    normalized = (key or "").strip().lower()
    resolved = SAMPLE_ALIASES.get(normalized, normalized)
    if resolved not in SAMPLES:
        available = ", ".join(sorted(SAMPLES.keys()))
        raise KeyError(f"Unknown sample key '{key}'. Available: {available}")
    return SAMPLES[resolved]


def list_samples() -> list[dict[str, Any]]:
    """列出所有内置演示样本的元数据摘要。"""
    return [sample.to_dict(include_code=False) for sample in SAMPLES.values()]
