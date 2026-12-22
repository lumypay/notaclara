# NotaClara

Projeto de código aberto em Python para experimentar a **Nota Fiscal de Serviço eletrônica (NFS-e) de padrão nacional**. Você pode gerar uma Declaração de Prestação de Serviços (DPS), assiná-la com um certificado de teste e acompanhar como a fila trata uma resposta incerta.

**Estágio experimental.** O ambiente simula a SEFIN Nacional. Não emite notas com validade fiscal. Use apenas dados fictícios e certificados gerados para os testes.

[Primeiro teste](#primeiro-teste) · [Suíte completa](#suíte-completa) · [Como contribuir](CONTRIBUTING.md) · [Segurança](SECURITY.md) · [Apache 2.0](LICENSE)

## Primeiro teste

Com Python 3.12 e SQLite disponíveis, execute na raiz do projeto em um ambiente descartável com acesso apenas a loopback. Esses quatro testes usam a biblioteca padrão e dispensam credenciais, Docker e esquemas fiscais.

```sh
python3 -B -m unittest -v test_service
```

O resultado esperado é `Ran 4 tests` e `OK`. Em [test_parallel](test_service.py), cinco requisições simultâneas com a mesma chave de idempotência devem produzir **um único identificador**. A primeira criação retorna HTTP 201 e as outras quatro consultas equivalentes retornam HTTP 200.

### Como interpretar a resposta

O serviço de prévia em [service.py](service.py) aceita `POST /v1/requests` com `Content-Type: application/json`, `Idempotency-Key: test_one` e o corpo de [example.json](example.json). O valor monetário é expresso em centavos.

| Resultado | Significado |
| --- | --- |
| `201` com `status: blocked` | A solicitação foi gravada localmente. O provedor fiscal está desativado. |
| `200` com o mesmo `id` | Uma repetição equivalente recuperou a solicitação gravada. |
| `409` | A chave foi reutilizada com conteúdo diferente ou o serviço já foi cadastrado com outra chave. |
| `422` | O conteúdo não atende ao formato do exemplo. |

Consulte `GET /v1/requests/{id}` para recuperar o estado. A prévia escuta apenas em loopback e não exige autenticação. Não publique essa porta.

## Onde começar no código

| Quero entender | Implementação | Exemplo ou teste |
| --- | --- | --- |
| Montagem, validação e assinatura da DPS | [nacional.py](nacional.py), [assinatura.py](assinatura.py) | [test_nacional.py](test_nacional.py) |
| Fila, isolamento por conta e eventos | [gateway.py](gateway.py), [fila.py](fila.py) | [tests/pg.py](tests/pg.py) |
| Reenvio após rejeição e resultado incerto | [tentativas.py](tentativas.py), [conciliacao.py](conciliacao.py) | [test_revision.py](test_revision.py), [test_conciliacao.py](test_conciliacao.py) |
| Cancelamento e substituição | [cancelamento.py](cancelamento.py), [substituicao.py](substituicao.py) | [test_cancelamento.py](test_cancelamento.py), [test_substituicao.py](test_substituicao.py) |
| Custódia do A1 e listas de certificados revogados (LCRs) | [custody.py](custody.py), [crl_store.py](crl_store.py) | [test_custody.py](test_custody.py), [test_crl_store.py](test_crl_store.py) |
| Recuperação e replicação dos backups | [reference_backup.py](reference_backup.py), [s3_archive.py](s3_archive.py) | [test_reference_backup.py](test_reference_backup.py), [tests/s3_lab.py](tests/s3_lab.py) |

### Integração pela fila

A fila tem uma interface própria. O exemplo de [example-v2.json](example-v2.json) representa uma clínica fictícia de Belo Horizonte. Os parâmetros ilustram um cenário de teste e não determinam o enquadramento tributário de outros prestadores.

Em `POST /requests`, use autenticação Bearer e envie `reference`, `sourceReference` e `tenantReference` como UUIDs, a revisão em `revision` e o conteúdo do exemplo em `fiscal`. A primeira revisão usa o UUID da solicitação como `Idempotency-Key`. As seguintes acrescentam `:N`, em que N é a revisão. As demais operações usam `/cancellations`, `/replacements` e `/reconcile`.

O receptor de `POST /events` deve verificar a assinatura HMAC-SHA256 sobre o timestamp, um ponto e o corpo bruto. Confira os cabeçalhos em [fila.py](fila.py). Valide também a idade da mensagem e a unicidade de `eventId` antes de executar qualquer ação.

## Suíte completa

Use Linux x86-64 com Docker, Bash, `uuidgen`, `/dev/shm` e suporte a `O_TMPFILE`. Trabalhe em uma cópia descartável que contenha apenas o projeto e os artefatos de teste. A suíte monta a árvore do projeto em leitura. Leia a [política de segurança](SECURITY.md) antes de executar.

1. Crie o diretório `work/`. Obtenha o [pacote de esquemas de produção restrita de 08/12/2026](https://www.gov.br/nfse/pt-br/biblioteca/documentacao-tecnica/producao-restrita/esquemas-xsd-producao-restrita-20261208.zip/@@download/file) e salve o ZIP original em `work/schema.zip`. O arquivo não é redistribuído. [schemas.py](schemas.py) verifica seu SHA-256.
2. Prepare as imagens com acesso à rede para baixar as dependências públicas. O build verifica os hashes das fontes nativas e dos pacotes listados nos arquivos de dependências.
3. Execute a suíte. Os serviços de teste usam redes isoladas, sem publicar portas.

```sh
bash build.sh
bash tests/check.sh
```

Para incluir o S3 simulado, use a opção nas duas etapas.

```sh
S3_LAB=1 bash build.sh
S3_LAB=1 bash tests/check.sh
```

O ensaio adicional verifica retenção em modo Compliance, retomada após perda de confirmação, avisos locais e recuperação do contêiner. Ele não acessa a AWS.

Se o teste indicar erro de esquema, compare `sha256sum work/schema.zip` com `DIGEST` em [schemas.py](schemas.py). Se faltar um arquivo `.id`, refaça o build com as mesmas opções do teste.

## Comunidade e licença

Correções, exemplos e melhorias na documentação são bem-vindos. Consulte o [guia de contribuição](CONTRIBUTING.md). Para falhas de segurança, use o [canal privado](SECURITY.md).

O código do NotaClara é distribuído sob a [Apache License 2.0](LICENSE). As dependências e os esquemas externos mantêm suas próprias licenças.
