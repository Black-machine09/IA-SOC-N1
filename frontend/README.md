# Frontend Sentinel SOC Triage

Frontend estático em HTML, CSS e JavaScript. A FastAPI serve esta pasta e a
API no mesmo endereço.

## Executar

Na raiz do projeto, inicia o backend:

```bash
uvicorn api.main:app --reload --port 8000
```

Abre <http://localhost:8000>. A documentação da API fica em
<http://localhost:8000/docs>.

O Dockerfile também inclui o frontend; ao publicar o container, a interface e
a API ficam disponíveis no mesmo domínio. `config.js` usa um URL vazio para
fazer as chamadas à API na mesma origem.
