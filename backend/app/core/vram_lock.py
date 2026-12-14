import asyncio
import httpx

class OllamaVRAMController:
    def __init__(self, base_url: str = "http://localhost:11434"):
        self.base_url = base_url
        self._lock = asyncio.Lock()

    async def generate(
        self,
        model: str,
        prompt: str,
        system: str | None = None,
        json_mode: bool = False,
        images: list[str] | None = None,
    ) -> dict:
        async with self._lock:
            payload = {
                "model": model,
                "prompt": prompt,
                "stream": False,
                "keep_alive": 0,
            }
            if system:
                payload["system"] = system
            if json_mode:
                payload["format"] = "json"
            if images:
                payload["images"] = images

            async with httpx.AsyncClient(timeout=120.0) as client:
                response = await client.post(f"{self.base_url}/api/generate", json=payload)
                response.raise_for_status()
                return response.json()

vram_controller = OllamaVRAMController()