# App da pizzaria (versão com servidor)

Este é o aplicativo completo, com servidor e banco de dados. Ele guarda cardápio, cores, equipe e pedidos de verdade. Cliente, atendente, cozinha e motoboy veem os pedidos ao vivo, cada um no seu celular.

## O que funciona
- Cardápio, combos, "Monte sua pizza", cores, fotos e textos editados pelo dono. Tudo fica salvo.
- Pedidos feitos pelo cliente chegam para o atendente em poucos segundos (a tela atualiza sozinha a cada 3 segundos).
- Logins reais: dono, atendentes e motoboys. As senhas ficam protegidas e ninguém consegue lê-las, nem olhando o banco.
- O cliente acompanha o pedido, e o andamento muda quando o atendente avança.
- Painel de controle do dono, com vendas, tempos, entregadores e fechamento de caixa.
- O arquivo `public/index.html` também abre sozinho no navegador, em modo protótipo (sem salvar nada).

## O que NÃO está pronto (próximas etapas)
- **Pagamento online (Pix e cartão pelo app):** está desligado. O cliente escolhe pagar na entrega ou na retirada. Para cobrar online é preciso ligar um serviço como Mercado Pago ou Asaas.
- **Avisos automáticos por WhatsApp e e-mail**, notificação no celular com o app fechado, impressão da comanda e iFood.
- **Conta do cliente** (endereços salvos, roleta) fica só no celular da pessoa.
- **Segurança:** o servidor agora recalcula os preços, limita tentativas de login, valida permissões e baixa backup pelo painel. Leia o `SEGURANCA.md` (inclui as limitações que ainda existem e o roteiro para um revisor externo).
- **Uma pizzaria por servidor.** Para vender para várias, publique um servidor para cada uma.
- As fotos ficam guardadas dentro do banco. Para cardápio com muitas fotos grandes, o ideal é um serviço de imagens.

## Como colocar no ar (exemplo com o Render)
Você precisa de uma conta no GitHub e uma no Render (render.com). Valores e planos mudam, confira no site.

1. Crie um repositório no GitHub e envie estes arquivos: `server.js`, `package.json`, `Dockerfile`, a pasta `public` e este `README.md`.
2. No Render, clique em **New > Web Service** e escolha o repositório. Em "Language" selecione **Docker**.
3. Escolha um plano pago. O plano grátis dorme e **apaga os dados**, então não serve para pizzaria de verdade.
4. Em **Disks**, adicione um disco com **Mount Path** `/data`. É nele que fica o banco de dados.
5. Em **Environment**, crie `DATA_DIR` com o valor `/data` e `SETUP_CODE` com um código secreto que você inventar (por exemplo `pizza-9X4k`). Opcional: `TRUST_HOPS` (padrão 2, para o Render; veja o `SEGURANCA.md` antes de mexer).
6. Clique em **Create Web Service** e espere publicar. O Render mostra o endereço (por exemplo `https://sua-pizzaria.onrender.com`).
7. Abra o endereço, toque em **Dono** e crie o acesso: digite o código de instalação (`SETUP_CODE`), seu e-mail e uma senha de **no mínimo 8 caracteres**.
8. Em **Equipe**, crie os atendentes e motoboys com usuário e senha.
9. Domínio próprio (por exemplo `pedidos.suapizzaria.com.br`): no Render, em **Settings > Custom Domains**.

Outras hospedagens que servem: Railway, Fly.io ou um servidor VPS. Em todas é preciso um **disco que não apaga** e **Node 22.13 ou mais novo** (o Dockerfile já cuida disso).

## Backup
Todo o banco é o arquivo `pizzaria.db` dentro da pasta de dados (`/data`). No painel do dono, aba **Pagamento**, há o botão de **baixar backup** (arquivo limpo, sem as chaves de sessão). O servidor também guarda um backup automático por dia (os 7 mais recentes) na pasta `backups`, dentro da pasta de dados. Guarde cópias fora do servidor.

## Testar no seu computador
Com o Node 22.13 ou mais novo: `SETUP_CODE=meucodigo node server.js` e abra `http://localhost:3000`.
