# CypherVerify

[English](README.md) | **Português**

O **CypherVerify** é um **verificador universal offline** para o ecossistema ScorpionCodeBr — criado para transformar o princípio *"não confie, verifique"* em um único passo simples, sem depender de internet ou servidor central (**zero dependências externas**, Python 3.10+).

## Para que serve na prática
Em vez de exigir um script diferente para cada projeto, o CypherVerify centraliza em uma CLI leve (e em uma página HTML estática) a conferência criptográfica de qualquer artefato local:
- **Instaladores e arquivos de release:** valida hashes **SHA-256** e arquivos sidecar `.sha256` antes de instalar ou executar (recusando symlinks por segurança).
- **Manifestos de release assinados (`cypherverify-manifest-v1`):** verifica a assinatura **Ed25519** sobre JSON canônico e pode conferir cada arquivo da pasta de distribuição (`--base-dir`).
- **Coleções temáticas do `cypherlibrary` (`cypherlibrary-collection-v1`):** valida listas curadas de obras assinadas offline por um curador.
- **Envelopes JSON com `sha256` interno:** confere relatórios do **`satoshi-bench`**, pacotes do **`crono-campo`** e qualquer JSON auto-verificável do ecossistema.
- **No navegador, sem servidor:** `web/index.html` calcula e compara SHA-256 localmente via Web Crypto API — nenhum arquivo sai da sua máquina.

## Uso
```bash
# Verificar um arquivo contra seu sidecar .sha256
python3 -m cypherverify.cli sha256 arquivo.zip --sidecar arquivo.zip.sha256

# Verificar automaticamente uma coleção assinada ou envelope JSON
python3 -m cypherverify.cli verify classicos.collection.json

# Verificar manifesto Ed25519 e conferir todos os arquivos da pasta
python3 -m cypherverify.cli verify manifest.json --base-dir ./dist

# Assinar um novo manifesto de release Ed25519
python3 -m cypherverify.cli sign-manifest --seed-hex <64-hex> --name meu-app --release-version 1.0.0 --out manifest.json dist/*
```

## Limite honesto da v0.1.0
A verificação criptográfica confirma que um arquivo **corresponde exatamente ao hash ou assinatura informados**, mas o usuário ainda precisa conferir a **chave pública oficial** (ou hash oficial) obtida por um canal confiável fora do próprio arquivo baixado.

## Licença
MIT — inclui a implementação Ed25519 RFC 8032 em Python puro do `cypherlibrary` (MIT).
