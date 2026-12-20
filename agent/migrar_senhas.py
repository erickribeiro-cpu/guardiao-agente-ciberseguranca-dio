#!/usr/bin/env python3
"""Migra senhas da coluna texto claro 'password' para hash scrypt em 'senha_hash'.

Uso:
    python3 migrar_senhas.py banco_de_dados.db --dry-run
    python3 migrar_senhas.py banco_de_dados.db --yes --lote 100

Processa em lotes com commit apos cada lote, de modo que uma interrupcao
perde apenas o lote em andamento. Grava CSV com as contas que nao tiveram
senha para reset. Faz backup automatico antes da primeira escrita.
Nao imprime senhas.
"""

import argparse
import csv
import os
import sqlite3
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app_segura

TABELA = "usuarios"
COLUNA_PLAINA = "password"
COLUNA_HASH = "senha_hash"
_SEM_HASH = f"{COLUNA_HASH} IS NULL OR {COLUNA_HASH} = ''"


def _colunas(conexao):
    return {linha[1] for linha in conexao.execute(f"PRAGMA table_info({TABELA})")}


def _contar(conexao, where=""):
    sql = f"SELECT COUNT(*) FROM {TABELA}"
    if where:
        sql += f" WHERE {where}"
    return conexao.execute(sql).fetchone()[0]


def _backup(caminho):
    destino = f"{caminho}.bak-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    origem = sqlite3.connect(caminho)
    copia = sqlite3.connect(destino)
    try:
        origem.backup(copia)
    finally:
        copia.close()
        origem.close()
    return destino


def _caminho_relatorio(caminho):
    base = os.path.splitext(caminho)[0]
    return f"{base}.reset-{datetime.now().strftime('%Y%m%d-%H%M%S')}.csv"


def migrar(caminho, dry_run=False, assumir_sim=False, tamanho_lote=100, relatorio=None):
    if not os.path.exists(caminho):
        print(f"ERRO: banco nao encontrado: {caminho}")
        return 2
    if tamanho_lote <= 0:
        print("ERRO: --lote deve ser maior que zero")
        return 2

    conexao = sqlite3.connect(caminho)
    try:
        colunas = _colunas(conexao)

        if COLUNA_HASH in colunas and COLUNA_PLAINA not in colunas:
            print("Banco ja migrado: senha_hash existe e 'password' foi removida.")
            return 0

        if COLUNA_PLAINA not in colunas:
            print("ERRO: nao encontrei a coluna 'password' em 'usuarios'.")
            print("Confirme o schema do banco antes de rodar.")
            return 2

        if COLUNA_HASH not in colunas:
            if dry_run:
                print(f"[dry-run] seria criada a coluna {COLUNA_HASH}")
                print(
                    f"[dry-run] senhas em '{COLUNA_PLAINA}' seriam convertidas "
                    f"e a coluna removida"
                )
                return 0
            conexao.execute(f"ALTER TABLE {TABELA} ADD COLUMN {COLUNA_HASH} TEXT")
            conexao.commit()

        pendentes = _contar(conexao, _SEM_HASH)
        print(f"Usuarios sem hash: {pendentes}")

        if dry_run:
            amostra = conexao.execute(
                f"SELECT username FROM {TABELA} WHERE {_SEM_HASH} LIMIT 20"
            ).fetchall()
            for (username,) in amostra:
                print(f"  - {username}")
            if pendentes > 20:
                print(f"  ... e mais {pendentes - 20}")
            print("[dry-run] nenhuma alteracao aplicada.")
            return 0

        if pendentes == 0:
            conexao.execute(f"ALTER TABLE {TABELA} DROP COLUMN {COLUNA_PLAINA}")
            conexao.commit()
            print(f"Coluna '{COLUNA_PLAINA}' removida (nada pendente).")
            print("Migracao concluida e verificada: todas as linhas com hash.")
            return 0

        if not assumir_sim:
            resposta = input(
                f"Converter as senhas em lotes de {tamanho_lote} e remover "
                f"'{COLUNA_PLAINA}' se nao restar nenhuma sem senha? [s/N] "
            )
            if resposta.strip().lower() not in ("s", "sim"):
                print("Cancelado. Nada foi alterado.")
                return 1

        backup = _backup(caminho)
        print(f"Backup criado: {backup}")

        if relatorio is None:
            relatorio = _caminho_relatorio(caminho)
        if not os.path.isdir(os.path.dirname(os.path.abspath(relatorio))):
            print(f"ERRO: diretorio do relatorio nao existe: {relatorio}")
            return 2

        hashcados = 0
        sem_senha = 0
        lote_num = 0
        ultimo_rowid = 0

        with open(relatorio, "w", newline="", encoding="utf-8") as arquivo:
            escritor = csv.writer(arquivo)
            escritor.writerow(("username", "motivo"))
            arquivo.flush()

            while True:
                linhas = conexao.execute(
                    f"SELECT rowid, username, {COLUNA_PLAINA} FROM {TABELA} "
                    f"WHERE ({_SEM_HASH}) AND rowid > ? ORDER BY rowid LIMIT ?",
                    (ultimo_rowid, tamanho_lote),
                ).fetchall()
                if not linhas:
                    break

                lote_num += 1
                ultimo_rowid = linhas[-1][0]
                no_lote = 0

                for _rowid, username, senha in linhas:
                    if senha is None or senha == "":
                        motivo = "senha_nula" if senha is None else "senha_vazia"
                        escritor.writerow((username, motivo))
                        sem_senha += 1
                        continue

                    hash_senha = app_segura._hash_senha(senha)
                    conexao.execute(
                        f"UPDATE {TABELA} SET {COLUNA_HASH} = ? WHERE rowid = ?",
                        (hash_senha, _rowid),
                    )
                    if not app_segura._verificar_senha(senha, hash_senha):
                        print(f"ERRO interno: nao foi possivel revalidar o hash de {username}")
                        conexao.rollback()
                        return 2
                    hashcados += 1
                    no_lote += 1

                conexao.commit()
                arquivo.flush()

                if lote_num > pendentes + 1:
                    print("ERRO: lote sem progresso; abortando para nao escrever em loop.")
                    return 2

                print(
                    f"Lote {lote_num}: {no_lote} hashificado(s), "
                    f"{len(linhas) - no_lote} sem senha"
                )

        print(f"Hashing concluido: {hashcados} usuario(s) em {lote_num} lote(s)")
        print(f"Relatorio de contas para reset: {relatorio} ({sem_senha} linha(s))")

        if sem_senha:
            print(f"ATENCAO: {sem_senha} usuario(s) sem senha definida.")
            print("Esses contas nao receberam hash e vao precisar de reset de senha.")
            print(f"Mantive a coluna '{COLUNA_PLAINA}' para voce decidir o que fazer com eles.")
            return 3

        conexao.execute(f"ALTER TABLE {TABELA} DROP COLUMN {COLUNA_PLAINA}")
        conexao.commit()
        print(f"Coluna '{COLUNA_PLAINA}' removida.")

        restantes = _contar(conexao, _SEM_HASH)
        if restantes:
            print(f"ERRO: {restantes} usuario(s) sem hash apos a migracao.")
            return 2

        print("Migracao concluida e verificada: todas as linhas com hash.")
        return 0
    except KeyboardInterrupt:
        print("\nInterrompido. Lotes ja commitados foram gravados; rode de novo para continuar.")
        return 130
    finally:
        conexao.close()


def main():
    parser = argparse.ArgumentParser(
        description="Migra senhas de texto claro para hash scrypt em lotes."
    )
    parser.add_argument("caminho_bd", help="caminho do banco de dados")
    parser.add_argument(
        "--dry-run", action="store_true", help="mostra o que seria feito sem alterar nada"
    )
    parser.add_argument("--yes", action="store_true", help="nao pede confirmacao")
    parser.add_argument(
        "--lote",
        type=int,
        default=100,
        help="quantas linhas processar por commit (padrao: 100)",
    )
    parser.add_argument(
        "--relatorio",
        help="caminho do CSV de contas para reset (padrao: <banco>.reset-<data>.csv)",
    )
    args = parser.parse_args()
    return migrar(
        args.caminho_bd,
        dry_run=args.dry_run,
        assumir_sim=args.yes,
        tamanho_lote=args.lote,
        relatorio=args.relatorio,
    )


if __name__ == "__main__":
    sys.exit(main())