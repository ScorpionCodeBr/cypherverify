# CypherVerify

[English](README.md) | **Português**

Verificador universal offline para o ecossistema ScorpionCodeBr (**zero dependências externas**, apenas biblioteca padrão do Python 3.10+).

## O que verifica
- **Hashes SHA-256** e arquivos sidecar `.sha256` (recusa symlinks por segurança).
- **Manifestos de release assinados** (`cypherverify-manifest-v1`, Ed25519 sobre JSON canônico + conferência opcional de arquivos).
- **Coleções temáticas do CypherLibrary** (`cypherlibrary-collection-v1`, Ed25519).
- **Envelopes JSON com SHA-256 interno** (relatórios e pacotes de auditoria com campo `sha256`).
- **Verificador no navegador:** abra `web/index.html` localmente para checar SHA-256 via Web Crypto sem enviar nenhum arquivo para a rede.

## Uso
```bash
python3 -m cypherverify.cli sha256 arquivo.zip --sidecar arquivo.zip.sha256
python3 -m cypherverify.cli verify classicos.collection.json
python3 -m cypherverify.cli verify manifest.json --base-dir ./dist
```

## Licença
MIT — inclui a implementação Ed25519 RFC 8032 em Python puro do `cypherlibrary` (MIT).
