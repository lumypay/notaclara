# Como contribuir com o NotaClara

Você pode começar melhorando um exemplo, reproduzindo um erro ou escrevendo um teste. Não é preciso ter certificado fiscal, cadastro municipal ou acesso a serviços comerciais.

**Suspeita de vulnerabilidade?** Use a [política de segurança](SECURITY.md) antes de abrir uma discussão pública.

## Relatar um problema

Procure primeiro nas issues abertas. Caso não encontre o mesmo comportamento, descreva em uma nova issue o que tentou fazer, o resultado esperado, o resultado observado e a menor sequência de passos que reproduz o problema. Inclua a revisão do projeto, a versão do Python e o ambiente de teste.

Use [example.json](example.json) ou [example-v2.json](example-v2.json) como ponto de partida. Se uma alteração depender de município, regime ou versão de leiaute, indique o cenário e a fonte pública que sustenta a regra. Não anexe documentos fiscais, logs completos, credenciais ou identificadores reais.

## Preparar uma mudança

1. Crie uma branch no seu fork a partir da branch padrão atualizada.
2. Trabalhe em uma mudança por vez. Para alterar o contrato HTTP ou o modelo de dados, descreva antes como os consumidores existentes serão afetados.
3. Reproduza o problema com um teste sintético. Faça a correção e confira o resultado.
4. Atualize a documentação, os exemplos e os testes relacionados. Mantenha detalhes específicos de cada consumidor nos respectivos adaptadores.
5. Revise o diff e os arquivos novos antes de enviar o pull request.

## Escolher os testes

| Área alterada | Verificação sugerida |
| --- | --- |
| Serviço de prévia | `python3 -B -m unittest -v test_service` |
| DPS, fila, assinaturas, banco ou custódia | [Suíte completa](README.md#suíte-completa) |
| Retenção, replicação ou monitoramento | Suíte completa com `S3_LAB=1` no build e no teste |
| Documentação | Abra os links relativos e execute os exemplos alterados em uma cópia limpa. |

Ao mudar o estado persistido, comece com um registro no formato anterior e teste a retomada após reinício. Para eventos e reenvios, simule uma resposta perdida depois da gravação. Verifique se a repetição preserva o histórico e não cria outro documento ou evento. Para mudanças de autorização, inclua uma tentativa com a conta errada.

## Antes de abrir o pull request

```sh
git status --short
git diff --cached --stat
git diff --cached --check
```

Leia também o conteúdo de `git diff --cached`. Os comandos acima não detectam todos os dados sensíveis. Não inclua o diretório `work/`, bancos, certificados, chaves, backups, configurações locais ou pacotes de esquemas de terceiros.

Na descrição do pull request, explique qual problema foi resolvido, como reproduzir o cenário, quais testes executou e o que ficou sem validar. Destaque mudanças incompatíveis, migrações e novas dependências. Identifique a origem e a licença de qualquer material externo.

## Licença e colaboração

Envie apenas material que você tenha direito de contribuir. As contribuições intencionalmente enviadas para inclusão no projeto seguem a seção 5 da [Apache License 2.0](LICENSE), salvo indicação explícita em contrário. Preserve atribuições e avisos aplicáveis.

Nas revisões, discuta o comportamento observável, trate as pessoas com respeito e apresente um exemplo quando houver divergência sobre uma regra fiscal.
