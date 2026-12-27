# ProjectCatalog — RunnerAuto 1.4.0

Repositório de dados: https://github.com/Kayber2/ProjectCatalog

O RunnerAuto 1.4.0 tenta baixar `catalog.json` e `catalog.json.sig`
deste repositório. O catálogo v4 assinado distribuído no aplicativo permanece
como fallback; não publique uma prévia sem assinatura.

## Iniciar publicação

1. Faça clone do repositório oficial. Copie o conteúdo desta pasta para o clone.
   Não sobrescreva histórico, arquivos existentes ou chaves de terceiros.
2. Instale Python 3 e `python -m pip install cryptography pillow`.
3. Configure a variável RUNNERAUTO_CATALOG_SIGNING_KEY apontando para a chave
   privada Ed25519 PEM original do RunnerAuto, mantida fora de Git. A chave
   pública do app não foi substituída, e nenhuma privada acompanha esta entrega.
4. Execute `python scripts/publish_catalog.py preview` para validar a origem.
5. Execute `python scripts/publish_catalog.py sign` e depois
   `python scripts/publish_catalog.py verify`.
6. Use a opção 9 do Publicador para publicar o catálogo no branch main.
   Catálogo e assinatura devem ser enviados no mesmo commit.
   Não faça push de catalog.preview.json.

## Corrigir links / artes

Edite projects/<id>/project.json. Substitua os arquivos WebP em
projects/<id>/assets/ (carousel.webp e installed.webp). Guarde a identidade
id. Aumente catalog_version em publication.json e atualize generated_at UTC.
O gerador calcula os SHA-256 e tamanhos. Não edite catalog.json gerado.
As imagens devem ter no máximo 2048 px por lado e 4 MiB por arquivo.

## Novo projeto

Crie uma pasta com ID estável, copie um project.json como modelo, altere os
links, nomes de pacote e acrescente um objeto portable:

```json
{
  "label": "Nome documentado",
  "executable": "runtime.exe",
  "gpus": ["AMD", "NVIDIA"],
  "package_sha256": "SUBSTITUIR_PELO_SHA256_REAL_DE_64_DIGITOS",
  "release": "v1.0.0"
}
```

Exemplo ilustrativo: o valor do hash acima é inválido propositalmente.
O adaptador portable é Windows x64 e executa o runtime com o caminho do
executável do jogo como único argumento, sem scripts remotos. Use somente
se esse contrato for documentado pelo upstream. Exige um único asset ZIP ou
EXE, hash oficial e release exata. Não habilita recursos de presets, saves
ou cache desconhecidos. Outros formatos e APIs exigem adaptador no motor.
Projetos já publicados não podem ter seu contrato de execução removido ou
alterado silenciosamente. Não remova o ID para descontinuar uma instalação.

## Atualização do aplicativo

Depois de publicar builds reais do RunnerAuto no repositório principal,
altere app_version em publication.json. A sequência é incrementada automaticamente a partir do manifesto assinado anterior; execute
a opção 10 do Publicador. O gerador consulta a release estável e exige
instaladores Windows e Linux com hashes e tamanhos confirmados pelo GitHub.
O manifesto é assinado com a chave original. Uma versão no JSON sem
artefatos reais não oferece atualização.

O Windows utiliza seu fluxo de instalador existente. Linux notifica a
disponibilidade; a instalação .run precisa ser iniciada pelo usuário.
Não são publicados automaticamente os binários nem enviados dados do usuário.
