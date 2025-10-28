// Arquivo: GoFitAPI/server.js

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt'); // Vamos usar isso no próximo passo
const jwt = require('jsonwebtoken'); // NOVO: Importe o JWT
const cors = require('cors');

// Chave Secreta para assinar o JWT (Mude este valor para algo complexo!)
const JWT_SECRET = 'sua_chave_secreta_e_longa_aqui';

const app = express();
const port = 3001;

// Sua URL de conexão (Mude para a sua!)
const MONGODB_URI = 'mongodb+srv://gofit-cluster-db:CUgofit-cluster-dbCU@gofit-cluster.bczgxv2.mongodb.net/?retryWrites=true&w=majority&appName=gofit-cluster';

// ----------------------------------------------------
// Conexão com o Banco de Dados
// ----------------------------------------------------

mongoose.connect(MONGODB_URI)
  .then(() => console.log('Conectado ao MongoDB Atlas!'))
  .catch(err => console.error('Erro de conexão com o MongoDB:', err));

// ----------------------------------------------------
// Middlewares
// ----------------------------------------------------

// Permite que o servidor leia requisições em formato JSON
app.use(express.json());
app.use(cors());

// ----------------------------------------------------
// Definição do Esquema (Modelo do Usuário)
// ----------------------------------------------------

const userSchema = new mongoose.Schema({
  email: {
    type: String,
    required: true,
    unique: true
  },
  password: { // Aqui será guardada a senha CRIPTOGRAFADA
    type: String,
    required: true
  }
});

const User = mongoose.model('User', userSchema);

// ----------------------------------------------------
// Rota de Cadastro (REGISTER)
// ----------------------------------------------------

app.post('/register', async (req, res) => {
  try {
    const { email, password } = req.body;

    // 1. Criptografar a senha (CRÍTICO DE SEGURANÇA!)
    const hashedPassword = await bcrypt.hash(password, 10); // 10 é o custo de processamento

    // 2. Criar um novo usuário com a senha criptografada
    const user = new User({
      email,
      password: hashedPassword
    });

    // 3. Salvar o usuário no banco de dados
    await user.save();

    res.status(201).send({ message: 'Usuário cadastrado com sucesso!' });

  } catch (error) {
    if (error.code === 11000) { // Código de erro do MongoDB para valor duplicado
      return res.status(400).send({ message: 'Este e-mail já está cadastrado.' });
    }
    console.error(error);
    res.status(500).send({ message: 'Erro ao cadastrar usuário.' });
  }
});

// ----------------------------------------------------
// Rota de Login (LOGIN)
// ----------------------------------------------------

app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // 1. Procurar o usuário pelo email
    const user = await User.findOne({ email });

    // Se o usuário não for encontrado
    if (!user) {
      return res.status(400).send({ message: 'E-mail ou senha inválidos.' });
    }

    // 2. Comparar a senha fornecida com a senha CRIPTOGRAFADA do DB
    const isMatch = await bcrypt.compare(password, user.password);

    // Se a senha não for correta
    if (!isMatch) {
      return res.status(400).send({ message: 'E-mail ou senha inválidos.' });
    }

    // 3. Gerar o Token JWT (A Chave de Acesso)
    // Guardamos o ID do usuário no token.
    const token = jwt.sign({ userId: user._id }, JWT_SECRET, { expiresIn: '1h' }); 
    // O token expira em 1 hora por segurança

    // 4. Sucesso: Retornar o Token para o Frontend
    res.status(200).send({ token, userId: user._id });

  } catch (error) {
    console.error(error);
    res.status(500).send({ message: 'Erro ao tentar fazer login.' });
  }
});

// ----------------------------------------------------
// MIDDLEWARE DE AUTENTICAÇÃO (VERIFICA O TOKEN)
// ----------------------------------------------------

const authMiddleware = (req, res, next) => {
  // 1. Tenta obter o token do cabeçalho 'Authorization'
  // O formato esperado é: 'Bearer [token]'
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).send({ message: 'Acesso negado. Token não fornecido.' });
  }

  // Extrai apenas o token, removendo 'Bearer '
  const token = authHeader.split(' ')[1];

  try {
    // 2. Verifica e decodifica o token usando a chave secreta
    const decoded = jwt.verify(token, JWT_SECRET);

    // 3. Adiciona o ID do usuário decodificado à requisição
    req.userId = decoded.userId;

    // Passa para a próxima função/rota
    next();
  } catch (error) {
    // Se a verificação falhar (token inválido ou expirado)
    return res.status(401).send({ message: 'Token inválido ou expirado.' });
  }
};

// ----------------------------------------------------
// Rotas de Usuário (Exemplo de Rota Protegida)
// ----------------------------------------------------

app.get('/profile', authMiddleware, async (req, res) => {
  try {
    // O userId está disponível graças ao middleware!
    const user = await User.findById(req.userId).select('-password'); // Não retorna a senha

    if (!user) {
      return res.status(404).send({ message: 'Usuário não encontrado.' });
    }

    res.status(200).send({
      message: 'Dados do perfil acessados com sucesso.',
      user
    });
  } catch (error) {
    res.status(500).send({ message: 'Erro ao buscar dados do perfil.' });
  }
});

// ----------------------------------------------------
// Inicialização do Servidor
// ----------------------------------------------------

app.listen(port, () => {
  console.log(`Servidor rodando em http://localhost:${port}`);
});