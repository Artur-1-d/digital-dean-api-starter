
from fastapi import FastAPI
from app.practice06.integration import install_practice06
from app.practice07.integration import install_practice07
from app.practice08.integration import install_practice08


app = FastAPI(
    title="Digital Dean API",
    version="0.8.0",
    description="Навчальний API системи «Цифровий деканат»",
)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {"status": "ok"}


install_practice06(app)
install_practice07(app)
install_practice08(app)
