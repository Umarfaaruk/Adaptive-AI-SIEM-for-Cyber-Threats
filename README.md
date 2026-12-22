# Adaptive AI SIEM for Cyber Threats

A prototype Security Information and Event Management (SIEM) tool. It classifies a security log line as **Benign**, **Anomaly** or **Attack** with a CNN + LSTM model, and simulates federated learning, where several clients improve one model without sharing their logs.

![Dashboard with threat counts, model scores and recently classified logs](docs/dashboard.png)

## Features

- Log classification with TF-IDF features and a CNN + LSTM model
- Federated learning simulation with weighted averaging (FedAvg)
- Django web app with registration, login, a dashboard and an admin site
- Every prediction is saved to the database and to an audit log
- Admins can train the model, run a federated round and download the processed dataset from the dashboard

Built with Python, TensorFlow, scikit-learn, pandas and Django 5.2. It uses SQLite by default and supports MySQL.

## Getting started

You need Python 3.11 to 3.13.

```bash
git clone https://github.com/Umarfaaruk/Adaptive-AI-SIEM-for-Cyber-Threats.git
cd Adaptive-AI-SIEM-for-Cyber-Threats/backend

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python manage.py migrate
python manage.py createsuperuser
python -m ml.preprocessing
python -m ml.train
python manage.py runserver
```

Open http://127.0.0.1:8000 and log in with the account you created. Accounts made on the registration page can classify logs, but only staff accounts can train the model.

### Settings

The defaults work for local development. To change them, copy `backend/.env.example` to `backend/.env`. With `DJANGO_DEBUG=false` you must also set `DJANGO_SECRET_KEY`, run `python manage.py collectstatic`, and serve the app over HTTPS.

To use MySQL, create a database named `cyber_threat`, run `pip install -r requirements-mysql.txt`, and set `DB_ENGINE=mysql` and the other `DB_` values in `.env`.

## Dataset

`datasets/raw_event_logs.csv` has 2,250 **synthetic** log lines, generated from 90 templates by `python -m ml.generate_dataset`. It is there so that the project runs out of the box.

To use your own logs, replace the file with a UTF-8 CSV that has these columns:

| Column | Required | Content |
| --- | --- | --- |
| `log_content` | Yes | The log line |
| `threat_label` | Yes | `Benign`, `Anomaly` or `Attack` |
| `template_id` | No | Groups near-identical lines, so that a group is never in both the training and test rows |

## Machine learning pipeline

Run these from `backend/`. Each step writes to `backend/artifacts/`.

| Step | Command | Output |
| --- | --- | --- |
| 1. Preprocess | `python -m ml.preprocessing` | `cyber_event_profiles.csv`, `tfidf_vectorizer.pkl` |
| 2. Train | `python -m ml.train` | `trained_model.keras` |
| 3. Train clients | `python -m ml.federated_client` | `clients/client_model_*.keras` |
| 4. Aggregate | `python -m ml.federated_aggregator` | `aggregated_model.keras` |

Preprocessing masks IP addresses and numbers, then builds 100 TF-IDF features. The model applies a 1D convolution, max pooling, an LSTM and a dense softmax layer.

In the federated step, the training rows are divided among three clients. Each client fine-tunes a copy of the trained model, and the server averages the weights in proportion to each client's row count. The web app uses the trained model unless `SIEM_ACTIVE_MODEL=federated` is set.

## Results

Measured on 450 synthetic lines from templates that were not used in training:

| Model | Accuracy | Macro F1 |
| --- | --- | --- |
| Trained | 0.858 | 0.857 |
| Federated | 0.884 | 0.884 |

The test rows come from only 18 templates, so small differences between models are not meaningful. A plain logistic regression on the same features scores 0.876, so on this dataset the neural network has no clear advantage. These numbers say nothing about real traffic: train and test on real labelled logs before relying on the results.

Steps 2 and 4 write precision, recall and confusion matrices to `backend/artifacts/metrics.json`.

## Web routes

| Route | Access | Purpose |
| --- | --- | --- |
| `/` | Public | Log in |
| `/register/` | Public | Create an account |
| `/dashboard/` | Logged in | Counts and recent logs |
| `/Predict_CyberThreat_Type/` | Logged in | Classify a log |
| `/train_model/` | Staff, POST | Preprocess and train |
| `/federated_aggregation/` | Staff, POST | Train clients and aggregate |
| `/Download_Trained_DataSets/` | Staff | Download the processed dataset |
| `/admin/` | Staff | Django admin |

Predictions are also written to `backend/logs/threat_logs.log`, one JSON entry per line after the timestamp.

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

- It classifies lines that you paste in. It does not collect logs from other systems.
- Training runs inside the web request, which suits a demo and small datasets.
- The federated clients are simulated on one machine.

## Contributing

Fork the repository, create a branch, and open a pull request with a short description of the change.
