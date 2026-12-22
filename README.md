# Adaptive AI SIEM for Cyber Threats

A prototype Security Information and Event Management (SIEM) tool. It classifies a security log line as **Benign**, **Anomaly** or **Attack** with a CNN + LSTM model, and simulates federated learning, where several clients improve one model without sharing their logs.

**Live demo: https://adaptive-ai-siem.onrender.com** (the first visit can take up to a minute while the free server wakes up)

![Live monitor with threat counts and a stream of classified logs](docs/live.png)

## Features

- Log classification with TF-IDF features and a CNN + LSTM model
- Federated learning simulation with weighted averaging (FedAvg)
- Public live monitor that classifies the requests the site receives, next to clearly marked sample logs
- Worldwide attack statistics from the [DShield](https://isc.sans.edu/) feed
- Token-protected API, so that other systems can send their logs
- Django web app with registration, login, a dashboard and an admin site
- Predictions by logged-in users and the API are saved to the database and to an audit log
- Admins can train the model, run a federated round and download the processed dataset from the dashboard

Built with Python, TensorFlow, scikit-learn, pandas and Django 5.2. It uses SQLite by default and supports MySQL. A trained model is included, and the web app runs it with NumPy, so a server does not need TensorFlow.

## Getting started

You need Python 3.11 or newer. Training needs 3.11 to 3.13.

```bash
git clone https://github.com/Umarfaaruk/Adaptive-AI-SIEM-for-Cyber-Threats.git
cd Adaptive-AI-SIEM-for-Cyber-Threats/backend

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Open http://127.0.0.1:8000 for the live monitor. Log in with the account you created to see the dashboard. To train models, also run `pip install -r requirements-ml.txt`. Only staff accounts can train from the dashboard.

### Settings

The defaults work for local development. To change them, copy `backend/.env.example` to `backend/.env`. With `DJANGO_DEBUG=false` you must also set `DJANGO_SECRET_KEY`, run `python manage.py collectstatic`, and serve the app over HTTPS.

To use MySQL, create a database named `cyber_threat`, run `pip install -r requirements-mysql.txt`, and set `DB_ENGINE=mysql` and the other `DB_` values in `.env`.

### Deploying

`render.yaml` describes a free [Render](https://render.com) web service. The free plan sleeps when idle and has no permanent disk, so accounts and logs are lost on a restart. Use MySQL to keep them.

## Live data

The live monitor shows two kinds of log lines, and each row says which it is:

- **Site visit**: a real request to the site. Known attack probes, such as a request for `/.env`, are shown as a standard example of their kind, and other unknown paths as `/unlisted-page`. Visitor addresses are not recorded in these rows.
- **Sample**: a generated line from the same templates as the training data.

To classify logs from your own systems, set `SIEM_INGEST_TOKEN` and send one line per request:

```bash
curl -X POST https://your-site.example/api/logs/ \
  -H "Authorization: Bearer $SIEM_INGEST_TOKEN" \
  -d '{"log": "Failed password for root from 203.0.113.9 port 4022 ssh2"}'
```

Staff can see these logs on the dashboard. They never appear on the live monitor.

## Dataset

`datasets/raw_event_logs.csv` has 2,825 **synthetic** log lines, generated from 113 templates by `python -m ml.generate_dataset`. It is there so that the project runs out of the box.

To use your own logs, replace the file with a UTF-8 CSV that has these columns:

| Column | Required | Content |
| --- | --- | --- |
| `log_content` | Yes | The log line |
| `threat_label` | Yes | `Benign`, `Anomaly` or `Attack` |
| `template_id` | No | Groups near-identical lines, so that a group is never in both the training and test rows |

## Machine learning pipeline

Run these from `backend/` after installing `requirements-ml.txt`. Each step writes to `backend/artifacts/`.

| Step | Command | Output |
| --- | --- | --- |
| 1. Preprocess | `python -m ml.preprocessing` | `cyber_event_profiles.csv`, `tfidf_vectorizer.pkl` |
| 2. Train | `python -m ml.train` | `trained_model.keras`, `trained.npz` |
| 3. Train clients | `python -m ml.federated_client` | `clients/client_model_*.keras` |
| 4. Aggregate | `python -m ml.federated_aggregator` | `aggregated_model.keras`, `federated.npz` |

Preprocessing masks IP addresses and numbers, then builds TF-IDF features. The model applies a 1D convolution, max pooling, an LSTM and a dense softmax layer.

In the federated step, the training rows are divided among three clients. Each client fine-tunes a copy of the trained model, and the server averages the weights in proportion to each client's row count. The web app uses the trained model unless `SIEM_ACTIVE_MODEL=federated` is set.

The web app reads the `.npz` files. It uses the ones in `backend/ml/pretrained/` until you train your own. `trained.npz` comes from a second training run on all rows, after the first run has been scored on the held-out rows.

## Results

Measured on synthetic lines from templates that were not used in training:

| Model | 5-fold cross-validation | Held-out rows |
| --- | --- | --- |
| CNN + LSTM | 0.79 | 0.94 |
| Federated | Not measured | 0.92 |
| Logistic regression, for comparison | 0.83 | 0.93 |

The cross-validation figure is the better guide. The held-out rows come from only 23 templates, and that score moved between 0.67 and 0.94 as templates were added during development. The simple baseline does about as well as the neural network on this dataset. None of these numbers describe real traffic: train and test on real labelled logs before relying on the results.

Steps 2 and 4 write precision, recall and confusion matrices to `backend/artifacts/metrics.json`.

## Web routes

| Route | Access | Purpose |
| --- | --- | --- |
| `/` | Public | Live monitor |
| `/Predict_CyberThreat_Type/` | Public | Classify a log. Visitors' text is not stored |
| `/login/`, `/register/` | Public | Log in or create an account |
| `/api/logs/` | Token, POST | Send a log from another system |
| `/dashboard/` | Logged in | Counts and recent logs |
| `/train_model/` | Staff, POST | Preprocess and train |
| `/federated_aggregation/` | Staff, POST | Train clients and aggregate |
| `/Download_Trained_DataSets/` | Staff | Download the processed dataset |
| `/admin/` | Staff | Django admin |

Saved predictions are also written to `backend/logs/threat_logs.log`, one JSON entry per line after the timestamp.

## Project structure

```
backend/
  cyber_threat/   Django settings and root URLs
  siem/           Web app: views, forms, models, audit log
  ml/             Dataset generator, preprocessing, model, training, federated learning
  tests/
frontend/
  templates/
  static/
datasets/         Input logs
```

## Tests

```bash
cd backend
pip install -r requirements-dev.txt
python manage.py test
ruff check .. && ruff format --check ..
```

## Limitations

- Other systems must send their logs to the API. There is no collection agent.
- Training runs inside the web request, which suits a demo and small datasets.
- The federated clients are simulated on one machine.

## Contributing

Fork the repository, create a branch, and open a pull request with a short description of the change.
