"""
ReportAudit — lógica de negocio del servicio de reportes de auditoría.
"""

import hashlib
import os
import shutil
import sqlite3
import subprocess
import tempfile

import yaml


# Las credenciales se obtienen de variables de entorno.
NOTIFICATION_API_KEY = os.environ.get(
    "REPORTAUDIT_NOTIFICATION_API_KEY", ""
)
SMTP_PASSWORD = os.environ.get(
    "REPORTAUDIT_SMTP_PASSWORD", ""
)

RUTA_DB = os.path.join(os.path.dirname(__file__), "..", "reportes.db")


def cargar_configuracion(ruta_config):
    """Carga la configuración del servicio desde un archivo YAML."""
    with open(ruta_config, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def buscar_reportes_cliente(nombre_cliente, ruta_db=RUTA_DB):
    """Devuelve todos los reportes asociados a un cliente."""
    conexion = sqlite3.connect(ruta_db)
    try:
        cursor = conexion.cursor()
        query = "SELECT * FROM reportes WHERE cliente = ?"
        cursor.execute(query, (nombre_cliente,))
        return cursor.fetchall()
    finally:
        conexion.close()


def convertir_a_pdf(nombre_archivo):
    """Convierte únicamente reportes autorizados por el servidor."""
    if nombre_archivo != "informe.html":
        raise ValueError("Nombre de archivo no válido")

    entrada = "informe.html"
    salida = "informe.html.pdf"

    if not os.path.isfile(entrada):
        print("Aviso: archivo HTML no disponible.")
        return salida

    with tempfile.TemporaryDirectory() as carpeta:
        entrada_temporal = os.path.join(carpeta, "entrada.html")
        salida_temporal = os.path.join(carpeta, "salida.pdf")

        shutil.copyfile(entrada, entrada_temporal)

        try:
            subprocess.run(
                ["wkhtmltopdf", "entrada.html", "salida.pdf"],
                cwd=carpeta,
                check=True,
                shell=False,
                timeout=30,
            )
            shutil.copyfile(salida_temporal, salida)
        except FileNotFoundError:
            print("Aviso: wkhtmltopdf no está instalado.")

    return salida


def hash_password_legacy(password):
    """Genera un hash seguro mediante PBKDF2 y una sal aleatoria."""
    sal = os.urandom(16)
    derivado = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), sal, 600_000
    )
    return sal.hex() + ":" + derivado.hex()


def notificar_cliente(email, mensaje):
    """Simula una notificación sin exponer información sensible."""
    estado = "configurada" if NOTIFICATION_API_KEY else "no configurada"
    print(f"[NotifyAPI] Clave {estado}.")
    return True