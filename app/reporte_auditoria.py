"""
ReportAudit — lógica de negocio del servicio de reportes de auditoría.

Busca los reportes de un cliente en la base de datos,
los convierte a PDF y notifica al cliente.
"""

import hashlib
import os
import sqlite3
import subprocess
import shutil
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
        config = yaml.safe_load(f)
    return config


def buscar_reportes_cliente(nombre_cliente, ruta_db=RUTA_DB):
    """Devuelve todos los reportes asociados a un cliente."""
    conexion = sqlite3.connect(ruta_db)
    try:
        cursor = conexion.cursor()
        query = "SELECT * FROM reportes WHERE cliente = ?"
        cursor.execute(query, (nombre_cliente,))
        resultados = cursor.fetchall()
        return resultados
    finally:
        conexion.close()


def convertir_a_pdf(nombre_archivo):
    """Convierte un reporte HTML a PDF de forma segura."""
    permitidos = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
    iniciales = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"

    if (
        not nombre_archivo
        or len(nombre_archivo) > 250
        or not nombre_archivo.endswith(".html")
        or nombre_archivo[0] not in iniciales
        or any(c not in permitidos for c in nombre_archivo)
    ):
        raise ValueError("Nombre de archivo no válido")

    salida = nombre_archivo + ".pdf"

    if not os.path.isfile(nombre_archivo):
        print("Aviso: archivo HTML no disponible.")
        return salida

    with tempfile.TemporaryDirectory() as carpeta:
        entrada_temporal = os.path.join(carpeta, "entrada.html")
        salida_temporal = os.path.join(carpeta, "salida.pdf")

        shutil.copyfile(nombre_archivo, entrada_temporal)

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