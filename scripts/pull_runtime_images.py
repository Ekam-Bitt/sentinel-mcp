"""Pre-pull the platform runtime images for smoother demos."""

from __future__ import annotations

import docker

from secure_mcp.config import get_settings


def main() -> None:
    settings = get_settings()
    images = [
        settings.python_image,
        settings.shell_image,
    ]
    if settings.http_image not in images:
        images.append(settings.http_image)
    client = docker.from_env()

    for image in images:
        print(f"Pulling {image}...")
        client.images.pull(image)
        print(f"Ready: {image}")


if __name__ == "__main__":
    main()
