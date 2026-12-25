# РГР — імітація TLS/SSL-рукостискання (базовий варіант)

Python + `cryptography`. Сервер генерує пару RSA-2048 і надсилає публічний ключ; клієнт шифрує premaster secret (RSA-OAEP),
обидві сторони виводять сеансові ключі PRF-функцією TLS 1.2, обмінюються зашифрованими «готовий» (Finished з перевіркою
хешу рукостискання), далі — чат і передача файлів через AES-256-GCM (порядкові номери проти повторів).
Розширений варіант (кореневий сертифікат, 5+ вузлів, broadcast) не виконувався.

```bash
pip install -r requirements.txt
python3 demo.py                          # повний автоматичний прогін
python3 -m tls_sim.server --port 4433    # термінал 1
python3 -m tls_sim.client --port 4433    # термінал 2 (/file <шлях>, /quit)
python3 -m unittest discover -s tests -v # 8 тестів
```
