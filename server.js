require('dotenv').config();
const express = require('express');
const fetch = require('node-fetch');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

const VT_API_KEY = process.env.VT_API_KEY;

app.post('/check-url', async (req, res) => {
  const { url } = req.body;

  if (!url) {
    return res.status(400).json({ error: 'URL gerekli' });
  }

  try {
    const submitRes = await fetch('https://www.virustotal.com/api/v3/urls', {
      method: 'POST',
      headers: {
        'x-apikey': VT_API_KEY,
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: `url=${encodeURIComponent(url)}`
    });

    const submitData = await submitRes.json();
    const analysisId = submitData.data.id;

    let result = null;
    for (let i = 0; i < 6; i++) {
      await new Promise(r => setTimeout(r, 2000));

      const analysisRes = await fetch(
        `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
        { headers: { 'x-apikey': VT_API_KEY } }
      );
      const analysisData = await analysisRes.json();

      if (analysisData.data.attributes.status === 'completed') {
        result = analysisData.data.attributes.stats;
        break;
      }
    }

    if (!result) {
      return res.json({ safe: null, message: 'Analiz tamamlanamadi, tekrar dene.' });
    }

    const isSafe = result.malicious === 0 && result.suspicious === 0;

    return res.json({
      safe: isSafe,
      stats: result
    });

  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Kontrol sirasinda hata olustu' });
  }
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Sunucu calisiyor: http://localhost:${PORT}`);
});