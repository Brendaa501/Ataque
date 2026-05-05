// Importa as bibliotecas necessárias
const express = require('express'); // cria o servidor web
const crypto = require('crypto');   // usada para criptografia
const cors = require('cors');       // permite acesso do front-end

// Cria o servidor
const app = express();

// Permite requisições de qualquer origem (frontend acessar backend)
app.use(cors());

// Permite receber JSON nas requisições
app.use(express.json());


// 🔐 CONFIGURAÇÃO DA CRIPTOGRAFIA

// Define o algoritmo de criptografia (AES 256 bits)
const algorithm = 'aes-256-cbc';

// Gera uma chave secreta aleatória (usada para criptografar e descriptografar)
const key = crypto.randomBytes(32); // 32 bytes = 256 bits


// 🧑‍💻 SIMULAÇÃO DE BANCO DE DADOS

let users = {
  "admin": { 
    password: "1234", // senha do usuário
    mfa: "000000"     // código MFA fixo (simulação)
  }
};


// 🚫 CONTROLE DE REQUISIÇÕES (ANTI-DDoS)

let requests = {}; 
// Vai guardar quantas requisições cada IP fez


// 📊 LOGS DO SISTEMA

let logs = []; 
// Armazena eventos importantes (login, erro, ataque, etc)


// 🔐 FUNÇÃO DE CRIPTOGRAFIA

function encrypt(text) {

  // Gera um IV (vetor de inicialização) aleatório
  // Serve para deixar cada criptografia única
  const iv = crypto.randomBytes(16);

  // Cria o "cifrador" usando algoritmo + chave + IV
  const cipher = crypto.createCipheriv(algorithm, key, iv);

  // Criptografa o texto
  let encrypted = cipher.update(text, 'utf8', 'hex');

  // Finaliza a criptografia
  encrypted += cipher.final('hex');

  // Retorna IV + dado criptografado (separados por :)
  return iv.toString('hex') + ':' + encrypted;
}


// 🔓 FUNÇÃO DE DESCRIPTOGRAFIA

function decrypt(text) {

  // Divide o IV e o texto criptografado
  const parts = text.split(':');

  // Recupera o IV
  const iv = Buffer.from(parts[0], 'hex');

  // Recupera o dado criptografado
  const encryptedText = parts[1];

  // Cria o "decifrador"
  const decipher = crypto.createDecipheriv(algorithm, key, iv);

  // Descriptografa
  let decrypted = decipher.update(encryptedText, 'hex', 'utf8');

  // Finaliza
  decrypted += decipher.final('utf8');

  return decrypted; // retorna o texto original
}


// 🚫 PROTEÇÃO CONTRA DDoS (SIMPLIFICADA)

function rateLimit(ip) {

  // Conta quantas vezes esse IP fez requisição
  requests[ip] = (requests[ip] || 0) + 1;

  // Se passar de 10 requisições → bloqueia
  if (requests[ip] > 10) {
    logs.push(`🚨 Possível DDoS detectado do IP: ${ip}`);
    return false;
  }

  return true; // permitido
}


// 🔑 ROTA DE LOGIN

app.post('/login', (req, res) => {

  const ip = req.ip; // pega o IP do usuário

  // Verifica se está abusando (DDoS)
  if (!rateLimit(ip)) {
    return res.status(429).json({ msg: "Bloqueado: muitas requisições!" });
  }

  const { user, password } = req.body;

  // Verifica usuário e senha
  if (users[user] && users[user].password === password) {

    logs.push(`✅ Login correto: ${user}`);

    // Não loga direto → pede MFA
    return res.json({ msg: "MFA requerido" });
  }

  logs.push(`❌ Tentativa inválida de login: ${user}`);

  res.status(401).json({ msg: "Login inválido" });
});


// 🔐 ROTA MFA (SEGUNDA ETAPA DE LOGIN)

app.post('/mfa', (req, res) => {

  const { user, code } = req.body;

  // Verifica o código MFA
  if (users[user] && users[user].mfa === code) {

    logs.push(`🔐 MFA validado para ${user}`);

    return res.json({ msg: "Autenticado com sucesso!" });
  }

  logs.push(`❌ MFA inválido para ${user}`);

  res.status(401).json({ msg: "Código inválido" });
});


// 🛒 ROTA DE COMPRA (COM CRIPTOGRAFIA)

app.post('/comprar', (req, res) => {

  const { data } = req.body;

  // Converte os dados em texto e criptografa
  const encrypted = encrypt(JSON.stringify(data));

  logs.push(`💰 Compra realizada (criptografada)`);

  // Retorna os dados criptografados
  res.json({
    msg: "Compra segura realizada!",
    criptografado: encrypted
  });
});


// 📊 ROTA PARA VER LOGS

app.get('/logs', (req, res) => {

  res.json({
    requisicoes: requests, // quantas requisições por IP
    logs: logs             // eventos do sistema
  });
});


// 🔍 ROTA PARA TESTAR DESCRIPTOGRAFIA

app.post('/decrypt', (req, res) => {

  try {
    const { data } = req.body;

    // Tenta descriptografar
    const decrypted = decrypt(data);

    res.json({ original: decrypted });

  } catch {
    res.status(400).json({ msg: "Erro ao descriptografar" });
  }
});


// 🚀 INICIA O SERVIDOR

app.listen(3001, () => {
  console.log("🔐 Servidor seguro rodando na porta 3001");
});