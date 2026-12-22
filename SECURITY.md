# Política de segurança do NotaClara

## Relate uma vulnerabilidade em privado

[Enviar um relato privado pelo GitHub](https://github.com/lumypay/notaclara/security/advisories/new)

Com sua conta do GitHub conectada, também é possível abrir **Security → Report a vulnerability** no repositório oficial. Não use issues, comentários, discussões ou pull requests públicos para relatar falhas.

Se o formulário estiver indisponível, peça aos mantenedores que restabeleçam o canal privado. Não descreva a falha em público. Se uma credencial tiver sido exposta, revogue ou substitua a credencial afetada sem esperar pela triagem.

### O que incluir

- Revisão ou versão, componente afetado e ambiente de execução.
- Comportamento esperado, comportamento observado e impacto provável.
- Passos mínimos de reprodução com dados inventados em um ambiente sob seu controle.
- Evidências sanitizadas e uma sugestão de correção, se disponível.

Não anexe chaves, senhas, tokens, arquivos A1, XML fiscal real, dados clínicos, endereços internos, backups ou logs completos. Substitua os valores sensíveis por exemplos fictícios antes de compartilhar qualquer trecho.

### Triagem e divulgação

A equipe de manutenção usa o relato privado para confirmar o cenário, avaliar o impacto e discutir a correção com quem reportou. Combine a divulgação pública nesse canal para que os consumidores possam se proteger. O projeto ainda não estabelece prazos garantidos de resposta ou correção.

## Escopo

A prioridade de triagem é a revisão atual da branch padrão. Não há versões estáveis com compromisso de manutenção de segurança. Informe a revisão afetada mesmo se tiver encontrado o problema em uma versão anterior.

São especialmente relevantes falhas de isolamento entre contas, vazamento de chaves, validação incorreta de XML e assinaturas, repetição indevida de eventos, aceitação de listas de revogação antigas e perda de integridade de backups.

## Uso seguro do laboratório

- Teste somente em ambientes descartáveis sob seu controle. Nunca direcione o laboratório a serviços fiscais oficiais, buckets reais ou sistemas de terceiros.
- Use exclusivamente os exemplos sintéticos e certificados de teste. O servidor de prévia não autentica usuários. Não publique portas.
- Revise os scripts antes de executá-los. A preparação das imagens baixa dependências públicas. A suíte monta a árvore do projeto em leitura. Use uma cópia sem segredos, arquivos pessoais ou configurações de acesso.
- O banco temporário usa autenticação `trust` em rede isolada. O ensaio de S3 tenta remover versões e reduzir a retenção para verificar bloqueios. Mantenha os simuladores isolados e nunca monte o socket Docker nos contêineres.
- O monitor do contêiner depende do host. Uma falha do próprio host exige supervisão independente.

A aprovação dos testes não constitui homologação fiscal, validação de uma cadeia oficial de certificação ou garantia de segurança para produção.
