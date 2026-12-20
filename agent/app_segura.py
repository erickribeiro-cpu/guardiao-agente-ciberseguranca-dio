"""Autenticação com consulta parametrizada e senha armazenada como hash (scrypt).

Substitui a versão vulnerável em app.py: a senha nunca entra na SQL como texto
e a comparação usa hash com salt por usuário, em vez de senha em claro.
"""

import hashlib
import hmac
import os
import sqlite3

_SCRYPT_N = 2 ** 14
_SCRYPT_R = 8
_SCRYPT_P = 1
_DKLEN = 32


def _hash_senha(senha, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(
        senha.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def _verificar_senha(senha, armazenada):
    if not isinstance(armazenada, str) or not armazenada:
        return False
    try:
        algoritmo, n, r, p, salt_hex, digest_hex = armazenada.split("$")
        if algoritmo != "scrypt":
            return False
        digest = hashlib.scrypt(
            senha.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(bytes.fromhex(digest_hex)),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


# Hash usado quando o usuário não existe: mantém o tempo de resposta parecido
# para não permitir descobrir quais usuários estão cadastrados.
_HASH_INEXISTENTE = _hash_senha("senha-aleatoria-inexistente")


def fazer_login(usuario, senha, caminho_bd="banco_de_dados.db"):
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return False
    if not usuario or not senha:
        return False

    conexao = sqlite3.connect(caminho_bd)
    try:
        cursor = conexao.cursor()
        # O valor vai como parâmetro ligado (?): o banco trata como dado,
        # nunca como parte da estrutura da query.
        cursor.execute(
            "SELECT senha_hash FROM usuarios WHERE username = ?",
            (usuario,),
        )
        linha = cursor.fetchone()
    finally:
        conexao.close()

    if linha is None:
        _verificar_senha(senha, _HASH_INEXISTENTE)
        return False

    hash_senha = linha[0]
    if not hash_senha:
        # conta sem hash (ex.: sem senha definida): recusa sem explodir
        return False

    return _verificar_senha(senha, hash_senha)