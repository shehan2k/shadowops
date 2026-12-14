from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    REASONING_MODEL: str = "llama3.2:1b"
    VISION_MODEL: str = "moondream"

settings = Settings()