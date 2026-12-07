from fastapi import FastAPI

app = FastAPI(title="Key Escrow Service")


@app.get("/")
def root():
    return {"status": "ok"}
