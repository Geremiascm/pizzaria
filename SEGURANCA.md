# Segurança do aplicativo — o que foi feito e o que ainda falta

Este documento serve para duas pessoas: para o dono do produto (você) e para o especialista que for revisar o código antes da venda. Ele não é laudo de segurança. Nenhum aplicativo é "à prova de invasão"; o que se faz é reduzir riscos e revisar com gente de fora.

## 1. O que foi reforçado

**Login e sessões**
- Senhas guardadas com scrypt (ninguém lê a senha, nem olhando o banco). Dono precisa de senha com 8+ caracteres.
- Limite de tentativas: 10 erros por conta em 15 min bloqueiam a conta; também há limite por IP. Usuário inexistente leva o mesmo tempo que usuário real (não revela quem existe).
- Sessão assinada (HMAC) e presa à senha atual: trocar a senha ou remover o funcionário derruba a sessão na hora. Validade: dono 7 dias, equipe 2 dias.
- Instalação (primeiro dono) só com o `SETUP_CODE`, com limite de tentativas.

**Preços e pedidos (o ponto mais crítico)**
- O servidor ignora o preço que o app manda. Ele recalcula tudo pelo cardápio salvo: itens, pizza por tamanho/sabor/borda (regra maior-preço ou média), combos, taxa do bairro e desconto da forma de pagamento.
- Desconto/cupom enviado é limitado ao máximo que a configuração permite.
- Status, pago, motoboy etc. enviados pelo cliente são descartados. Quantidades, textos, telefone, bairro e formas de pagamento são validados e cortados em tamanho máximo. Desenhos (SVG) com código são descartados.

**Permissões por papel (conferidas no servidor)**
- Cliente: só vê o próprio pedido (precisa da chave secreta do pedido).
- Atendente: avança etapa (não volta), escolhe motoboy só com pizza pronta, marca mesa paga. Não altera configuração, nem marca pagamento, nem baixa backup.
- Motoboy: só enxerga e mexe nos pedidos dele, e só nos campos de saída/entrega e horário previsto.
- Dono: configuração, pagamento, relatórios, backup.
- A configuração pública não contém usuários, senhas nem hashes da equipe.

**Navegador e rede**
- Política de segurança de conteúdo (CSP) com `nonce` por acesso: o navegador recusa script que não seja o do app. Escape de HTML em todo texto vindo de cliente (testado com carga maliciosa em todas as telas, com e sem CSP).
- Cabeçalhos: anti-iframe (clickjacking), nosniff, HSTS, sem referrer, permissões de dispositivo desligadas.
- Limites de tamanho de requisição e tempo (lentidão proposital de atacante), limites de pedidos por IP/telefone/hora.

**Dados**
- Backup pelo painel do dono (sem as chaves de sessão) e backup diário automático (7 últimos).
- Registro de eventos importantes (login falho, bloqueios, preço corrigido, pedido recusado) no log do servidor, em linhas JSON.

## 2. Como foi verificado
- 72 testes automáticos de ataque contra o servidor (arquivo `apitest.js` na pasta de trabalho): setup indevido, preço adulterado, item inexistente, quantidade negativa, desconto forjado, mudança de status/pagamento por quem não pode, motoboy vendo pedido alheio, token forjado, sessão revogada, backup sem segredos, cabeçalhos, força bruta com IP falso. Resultado: 72 aprovados, 0 falhas.
- Teste no navegador: pedidos de 4 tipos (bebida, pizza 1 sabor, 2 sabores com borda, entrega com cupom) tiveram total igual no app e no servidor, sem erros de CSP.
- Teste de XSS com texto malicioso em nome, endereço, complemento, observação e itens, em todas as telas: nada executou.
- Isso é um autoteste, feito pelo mesmo assistente que escreveu o código. **Não substitui revisão independente.**

## 3. Limitações conhecidas (diga isto ao revisor e ao cliente)
1. **Roleta/cupom é decidida no navegador.** Um atacante pode sempre pegar o prêmio máximo permitido. O servidor limita ao teto configurado, então o prejuízo é limitado, mas existe. Cupom FORNO5 está fixo no código.
2. **Pagamento online não existe.** Hoje é na entrega/retirada. Quando for feito (Asaas/Mercado Pago): chave de API só no servidor, nunca na configuração enviada ao navegador; confirmar o pagamento por webhook com verificação de assinatura; nunca confiar no "pago" enviado pelo navegador.
3. **Atendente e motoboy conseguem ver valores** de pedido pela API (a tela não mostra, mas o dado vem).
4. **IP real no Render:** o servidor usa `TRUST_HOPS=2` (penúltimo IP do cabeçalho X-Forwarded-For). Isso veio de uma discussão da comunidade, não da documentação oficial. **Confira nos logs** se o IP registrado é o seu ao fazer login. Se estiver errado, a proteção por IP fica fraca (a proteção por conta continua).
5. **Plano grátis do Render apaga dados** e dorme. Para cliente real: plano pago + disco persistente + backups guardados fora.
6. Conta/endereços do cliente ficam só no celular dele. Não há "esqueci a senha" para cliente.
7. Sem controle de horário de funcionamento no servidor (só no app).
8. Dono carrega todo o histórico em cada atualização: com muito volume vai ficar lento (falta paginação).
9. Sem autenticação de dois fatores para o dono.
10. Sem aviso de privacidade (LGPD) na tela.
11. Uma pizzaria por servidor (sem multi-cliente). Cada cliente precisa do próprio servidor, repositório, banco e `SETUP_CODE`.

## 4. Roteiro para o revisor externo
Peça a um desenvolvedor/pentester com experiência em Node e aplicações web (peça orçamento fechado):
1. Ler `server.js` inteiro (≈400 linhas, sem dependências externas) e `public/index.html`.
2. Rodar as mesmas verificações (OWASP Top 10: controle de acesso, injeção, XSS, autenticação, configuração insegura).
3. Revisar especialmente: cálculo de preço (`unitPrice`, `maxDisc`), regras de `checkPatch`, geração/validação de token, extração do IP (`clientIp`), limpeza de SVG (`cleanSvg`), CSP.
4. Testar na hospedagem real (Render), não só local.
5. Confirmar o comportamento de `X-Forwarded-For` e `TRUST_HOPS`.
6. Entregar relatório com severidade e correções.

## 5. Parte jurídica (não é conselho jurídico)
O assistente não é advogado. Antes de vender, converse com um advogado sobre: contrato de prestação de serviço com limite de responsabilidade, termos de uso, política de privacidade e adequação à LGPD (você trata dados pessoais de clientes dos seus clientes), e se faz sentido seguro de responsabilidade. Defina também quem é responsável por backup, por vazamentos e por prazos de resposta.

## 6. Checklist antes de cada venda
- [ ] Revisão externa feita e correções aplicadas
- [ ] Plano pago + disco persistente + backup baixado fora do servidor
- [ ] `SETUP_CODE` novo e forte; senha do dono forte (guardada em gerenciador de senhas)
- [ ] `TRUST_HOPS` conferido nos logs
- [ ] Contrato e política de privacidade revisados por advogado
- [ ] Teste de pedido real de ponta a ponta no servidor do cliente
