from fastapi import FastAPI
from app.practice06.integration import install_practice06


app = FastAPI(
    title="Digital Dean API",
    version="0.6.0",
    description="Навчальний API системи «Цифровий деканат»",
)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {"status": "ok"}


install_practice06(app)