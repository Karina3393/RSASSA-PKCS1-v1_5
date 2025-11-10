
"""
sign_and_verify.py

Підписи (RSASSA-PKCS1-v1_5) з SHA-256 для файлу зображення.
Вхідні файли (в тій же папці):
 - tux-72.png
 - private.pem
 - public.pem

Виводить:
 - підпис в Base64 (в консоль та в signature.b64)
 - результат верифікації для оригіналу та для зміненого файлу
"""

import base64
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

IMAGE_FILE = Path("tux-72.png")
PRIVATE_KEY_FILE = Path("private_key.pem")
PUBLIC_KEY_FILE = Path("public_key.pem")
SIGNATURE_B64_FILE = Path("signature.b64")
TAMPERED_IMAGE = Path("tux-72_tampered.png")


def load_file(path: Path) -> bytes:
    if not path.exists():
        print(f"Помилка: файл не знайдено: {path}")
        sys.exit(1)
    return path.read_bytes()


def load_private_key(path: Path):
    data = load_file(path)
    return serialization.load_pem_private_key(data, password=None)


def load_public_key(path: Path):
    data = load_file(path)
    return serialization.load_pem_public_key(data)


def sign_data(private_key, data: bytes) -> bytes:
    signature = private_key.sign(
        data,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    return signature


def verify_signature(public_key, data: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(
            signature,
            data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False


def tamper_file(original_path: Path, tampered_path: Path):
    """
    Робимо невелику зміну — створюємо копію й додаємо один байт у кінець.
    (Цього достатньо, щоб змінився хеш і підпис більше не проходив.)
    """
    data = load_file(original_path)
    tampered = data + b"\x00"
    tampered_path.write_bytes(tampered)
    print(f"Створено змінений файл: {tampered_path} (додано 1 байт)")


def main():
    print("=== RSASSA-PKCS1-v1_5 + SHA-256: підпис та перевірка ===")

    private_key = load_private_key(PRIVATE_KEY_FILE)
    public_key = load_public_key(PUBLIC_KEY_FILE)
    image_data = load_file(IMAGE_FILE)

    signature = sign_data(private_key, image_data)
    signature_b64 = base64.b64encode(signature).decode("ascii")

    SIGNATURE_B64_FILE.write_text(signature_b64, encoding="utf-8")
    print("\nПідпис (Base64):")
    print(signature_b64)
    print(f"\nПідпис збережено у: {SIGNATURE_B64_FILE}")

    ok_original = verify_signature(public_key, image_data, signature)
    print(f"\nПеревірка для оригінального файлу: {'УСПІШНО' if ok_original else 'НЕВДАЧА'}")

    tamper_file(IMAGE_FILE, TAMPERED_IMAGE)
    tampered_data = load_file(TAMPERED_IMAGE)

    ok_tampered = verify_signature(public_key, tampered_data, signature)
    print(f"Перевірка для зміненого файлу: {'УСПІШНО' if ok_tampered else 'НЕВДАЧА (як і очікувалось)'}")

    if ok_original and not ok_tampered:
        print("\nВисновок: підпис дійсний для оригіналу і недійсний для зміненого файлу — все працює правильно.")
    elif not ok_original:
        print("\nУВАГА: підпис не підтверджується навіть для оригіналу. Перевір ключі та формат.")
    else:
        print("\nРезультат нетиповий; перевірте ключі й дані.")

if __name__ == "__main__":
    main()
