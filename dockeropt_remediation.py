import os
import json
import time
import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import requests
import docker
from dotenv import load_dotenv

# Charge les variables d'environnement depuis le fichier .env si présent
load_dotenv()

# Configuration des Logs
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("dockeropt_remediation.log"),
        logging.StreamHandler()
    ]
)

# ==========================================
# CHARGEMENT SÉCURISÉ DE LA CONFIGURATION
# ==========================================
CONFIG_PATH = "monitoring/dockeropt_config.json"

# Valeurs par défaut
PROMETHEUS_URL = "http://localhost:9090"
CHECK_INTERVAL_SECONDS = 15
REPORT_INTERVAL_CYCLES = 10  # Envoie un diagnostic complet tous les 10 cycles (~2.5 minutes)

SEUIL_CPU_CONTAINER = 80.0
SEUIL_RAM_CONTAINER_MB = 400.0
SEUIL_CPU_HOST = 90.0
SEUIL_RAM_HOST_PERCENT = 85.0

SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = os.getenv("DOCKEROPT_SMTP_USER", "")
SMTP_PASSWORD = os.getenv("DOCKEROPT_SMTP_PASSWORD", "")
ALERT_EMAIL_RECIPIENT = os.getenv("DOCKEROPT_ALERT_RECIPIENT", "")

# Chargement complémentaire depuis le fichier JSON s'il existe
if os.path.exists(CONFIG_PATH):
    try:
        with open(CONFIG_PATH, "r") as f:
            config = json.load(f)
            PROMETHEUS_URL = config.get("prometheus_url", PROMETHEUS_URL)
            CHECK_INTERVAL_SECONDS = config.get("check_interval_seconds", CHECK_INTERVAL_SECONDS)
            
            thresholds = config.get("thresholds", {})
            SEUIL_CPU_CONTAINER = thresholds.get("container_cpu_limit_percent", SEUIL_CPU_CONTAINER)
            SEUIL_RAM_CONTAINER_MB = thresholds.get("container_ram_limit_mb", SEUIL_RAM_CONTAINER_MB)
            SEUIL_CPU_HOST = thresholds.get("host_cpu_limit_percent", SEUIL_CPU_HOST)
            SEUIL_RAM_HOST_PERCENT = thresholds.get("host_ram_limit_percent", SEUIL_RAM_HOST_PERCENT)
            
            smtp_cfg = config.get("smtp", {})
            SMTP_SERVER = smtp_cfg.get("server", SMTP_SERVER)
            SMTP_PORT = smtp_cfg.get("port", SMTP_PORT)
            if not SMTP_USER:
                SMTP_USER = smtp_cfg.get("sender_email", SMTP_USER)
            if not SMTP_PASSWORD:
                SMTP_PASSWORD = smtp_cfg.get("sender_password", SMTP_PASSWORD)
            if not ALERT_EMAIL_RECIPIENT:
                ALERT_EMAIL_RECIPIENT = smtp_cfg.get("receiver_email", ALERT_EMAIL_RECIPIENT)
            logging.info("Configuration JSON chargée.")
    except Exception as e:
        logging.error(f"Erreur lors de la lecture de la configuration JSON : {e}")

# ==========================================
# INITIALISATION DOCKER ET ÉTAT DU SCRIPT
# ==========================================
try:
    docker_client = docker.from_env()
    logging.info("Connexion réussie à l'API Docker locale.")
except Exception as e:
    logging.error(f"Impossible de se connecter à l'API Docker : {e}")
    docker_client = None

# Trackers d'états
violations_tracker = {}
cycle_counter = 0

# ==========================================
# RECHERCHE INTELLIGENTE DU CONTENEUR (Évite le 404)
# ==========================================
def obtenir_conteneur_docker(service_name):
    """Recherche un conteneur par son nom exact, ses variantes de compose ou ses labels."""
    if not docker_client:
        return None
    
    # Liste de motifs de noms possibles générés par Docker / Docker Compose
    noms_possibles = [
        service_name,
        f"scan-pipeline-{service_name}-1",
        f"scan-pipeline_{service_name}_1",
        f"scan-pipeline-{service_name}"
    ]
    
    for nom in noms_possibles:
        try:
            return docker_client.containers.get(nom)
        except docker.errors.NotFound:
            continue
            
    # Si non trouvé par nom, recherche par étiquette de service Docker Compose
    try:
        for container in docker_client.containers.list(all=True):
            if container.labels.get("com.docker.compose.service") == service_name:
                return container
    except Exception as e:
        logging.error(f"Erreur lors de la recherche par étiquette pour {service_name} : {e}")
        
    return None

# ==========================================
# ENVOI DES NOTIFICATIONS PAR EMAIL
# ==========================================
def envoyer_alerte_email(sujet, message_html):
    """Envoie un e-mail au format HTML à l'équipe DevOps."""
    if not SMTP_USER or not SMTP_PASSWORD:
        logging.warning("SMTP non configuré. Envoi d'e-mail annulé.")
        return

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[DockerOpt] {sujet}"
        msg["From"] = SMTP_USER
        msg["To"] = ALERT_EMAIL_RECIPIENT

        part_html = MIMEText(message_html, "html")
        msg.attach(part_html)

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(SMTP_USER, ALERT_EMAIL_RECIPIENT, msg.as_string())
        logging.info(f"E-mail envoyé avec succès : '{sujet}'")
    except Exception as e:
        logging.error(f"Échec de l'envoi de l'e-mail : {e}")

# ==========================================
# AUTO-REMÉDIATION / OPTIMISATION
# ==========================================
def appliquer_remediation_docker(service_name, raison):
    """Prend des mesures correctives sur un conteneur et envoie une alerte immédiate."""
    container = obtenir_conteneur_docker(service_name)
    if not container:
        logging.error(f"Erreur de remédiation : impossible de trouver le conteneur pour le service '{service_name}'")
        return

    try:
        nom_reel = container.name
        logging.warning(f"ACTION CORRECTIVE sur {nom_reel} : {raison}")

        # Action d'optimisation : Redémarrer le conteneur pour vider le cache/RAM
        container.restart(timeout=10)

        sujet_email = f"Auto-Remédiation appliquée sur {nom_reel}"
        corps_email = f"""
        <html>
            <body style="font-family: Arial, sans-serif; color: #333;">
                <div style="background-color: #e74c3c; color: white; padding: 15px; border-radius: 5px 5px 0 0;">
                    <h2 style="margin: 0;">DockerOpt : Auto-Remédiation Activée</h2>
                </div>
                <div style="padding: 20px; border: 1px solid #ddd; border-top: none; border-radius: 0 0 5px 5px;">
                    <p>Bonjour l'équipe DevOps ITDC,</p>
                    <p>Le conteneur <strong>{nom_reel}</strong> a enfreint les règles de performance de l'infrastructure.</p>
                    <table style="width: 100%; border-collapse: collapse; margin: 15px 0;">
                        <tr style="background-color: #f2f2f2;"><td style="padding: 8px; border: 1px solid #ddd;"><strong>Conteneur</strong></td><td style="padding: 8px; border: 1px solid #ddd;">{nom_reel}</td></tr>
                        <tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Raison détectée</strong></td><td style="padding: 8px; border: 1px solid #ddd; color: #e74c3c;">{raison}</td></tr>
                        <tr style="background-color: #f2f2f2;"><td style="padding: 8px; border: 1px solid #ddd;"><strong>Action de remédiation</strong></td><td style="padding: 8px; border: 1px solid #ddd; font-weight: bold;">Redémarrage automatique (Restart)</td></tr>
                        <tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Résultat</strong></td><td style="padding: 8px; border: 1px solid #ddd; color: #2ecc71; font-weight: bold;">Mémoire RAM vidée et libérée</td></tr>
                    </table>
                    <p style="font-size: 12px; color: #777;">Cette action a été gérée de manière autonome par le script de remédiation DockerOpt.</p>
                </div>
            </body>
        </html>
        """
        envoyer_alerte_email(sujet_email, corps_email)
    except Exception as e:
        logging.error(f"Erreur lors de la remédiation de {service_name} : {e}")

# ==========================================
# GÉNÉRATION DU RAPPORT DE DIAGNOSTIC COMPLET
# ==========================================
def generer_rapport_diagnostic(metrics_data, host_cpu, host_ram):
    """Envoie un rapport de diagnostic complet par e-mail avec un tableau stylisé."""
    lignes_tableau = ""
    for service, data in metrics_data.items():
        cpu = data.get("cpu", 0.0)
        ram = data.get("ram", 0.0)
        
        # Alerte visuelle si dépassement des seuils
        style_cpu = "color: #e74c3c; font-weight: bold;" if cpu > SEUIL_CPU_CONTAINER else "color: #2ecc71;"
        style_ram = "color: #e74c3c; font-weight: bold;" if ram > SEUIL_RAM_CONTAINER_MB else "color: #2ecc71;"
        
        lignes_tableau += f"""
        <tr>
            <td style="padding: 10px; border: 1px solid #ddd; font-weight: bold;">{service}</td>
            <td style="padding: 10px; border: 1px solid #ddd; {style_cpu}">{cpu:.2f} %</td>
            <td style="padding: 10px; border: 1px solid #ddd; {style_ram}">{ram:.1f} Mo</td>
        </tr>
        """

    html = f"""
    <html>
        <body style="font-family: Arial, sans-serif; color: #333; line-height: 1.6;">
            <div style="background-color: #34495e; color: white; padding: 15px; border-radius: 5px 5px 0 0;">
                <h2 style="margin: 0; text-align: center;">DockerOpt : Rapport de Diagnostic Hebdomadaire</h2>
            </div>
            <div style="padding: 20px; border: 1px solid #ddd; border-top: none; border-radius: 0 0 5px 5px;">
                <h3>État de santé de la machine Hôte (Kali Linux) :</h3>
                <ul>
                    <li><strong>Utilisation CPU :</strong> {host_cpu:.2f} % (Seuil limite : {SEUIL_CPU_HOST}%)</li>
                    <li><strong>Utilisation RAM :</strong> {host_ram:.2f} % (Seuil limite : {SEUIL_RAM_HOST_PERCENT}%)</li>
                </ul>

                <h3>État détaillé de vos microservices Docker :</h3>
                <table style="width: 100%; border-collapse: collapse; margin-top: 15px;">
                    <thead>
                        <tr style="background-color: #2c3e50; color: white;">
                            <th style="padding: 10px; border: 1px solid #ddd; text-align: left;">Microservice</th>
                            <th style="padding: 10px; border: 1px solid #ddd; text-align: left;">Consommation CPU</th>
                            <th style="padding: 10px; border: 1px solid #ddd; text-align: left;">Consommation RAM</th>
                        </tr>
                    </thead>
                    <tbody>
                        {lignes_tableau}
                    </tbody>
                </table>
                <p style="font-size: 11px; color: #999; margin-top: 20px; text-align: center;">
                    Rapport généré automatiquement par l'agent intelligent de DockerOpt - ITDC.
                </p>
            </div>
        </body>
    </html>
    """
    envoyer_alerte_email("Rapport de Diagnostic Global", html)

# ==========================================
# COLLECTE DES MÉTRIQUES DEPUIS PROMETHEUS
# ==========================================
def requeter_prometheus(query):
    """Requête l'API Prometheus et renvoie les résultats."""
    try:
        response = requests.get(f"{PROMETHEUS_URL}/api/v1/query", params={"query": query}, timeout=5)
        if response.status_code == 200:
            return response.json().get("data", {}).get("result", [])
    except Exception as e:
        logging.error(f"Erreur de connexion Prometheus : {e}")
    return []

# ==========================================
# ANALYSE ET DIAGNOSTIC GLOBAL
# ==========================================
def analyser_systeme():
    """Analyse les métriques et prend des décisions."""
    global cycle_counter
    cycle_counter += 1
    logging.info(f"Lancement de l'analyse des ressources (Cycle #{cycle_counter})...")

    # Structure temporaire pour stocker les métriques du rapport
    metrics_report = {}

    # 1. ANALYSE DU CPU DES CONTENEURS
    query_cpu = 'sum(rate(container_cpu_usage_seconds_total{container_label_com_docker_compose_service!=""}[1m])) by (container_label_com_docker_compose_service) * 100'
    res_cpu = requeter_prometheus(query_cpu)
    for m in res_cpu:
        service = m["metric"].get("container_label_com_docker_compose_service")
        val = float(m["value"][1])
        if service not in metrics_report:
            metrics_report[service] = {"cpu": 0.0, "ram": 0.0}
        metrics_report[service]["cpu"] = val

        # Détection surcharge CPU
        if val > SEUIL_CPU_CONTAINER:
            violations_tracker[service] = violations_tracker.get(service, 0) + 1
            logging.warning(f"Surcharge CPU sur {service} ({val:.1f}%)")
            if violations_tracker[service] >= 3:
                appliquer_remediation_docker(service, f"Surcharge CPU prolongée ({val:.1f}%)")
                violations_tracker[service] = 0
        else:
            if service in violations_tracker:
                violations_tracker[service] = max(0, violations_tracker[service] - 1)

    # 2. ANALYSE DE LA RAM DES CONTENEURS
    query_ram = 'container_memory_usage_bytes{container_label_com_docker_compose_service!=""} / 1024 / 1024'
    res_ram = requeter_prometheus(query_ram)
    for m in res_ram:
        service = m["metric"].get("container_label_com_docker_compose_service")
        val = float(m["value"][1])
        if service not in metrics_report:
            metrics_report[service] = {"cpu": 0.0, "ram": 0.0}
        metrics_report[service]["ram"] = val

        # Détection surcharge RAM
        if val > SEUIL_RAM_CONTAINER_MB:
            logging.warning(f"Surcharge RAM sur {service} ({val:.1f} Mo > {SEUIL_RAM_CONTAINER_MB} Mo)")
            appliquer_remediation_docker(service, f"Consommation RAM excessive ({val:.1f} Mo)")

    # 3. ANALYSE DE L'HÔTE KALI
    host_cpu_val = 0.0
    res_h_cpu = requeter_prometheus('100 - (avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100)')
    if res_h_cpu:
        host_cpu_val = float(res_h_cpu[0]["value"][1])

    host_ram_val = 0.0
    res_h_ram = requeter_prometheus('100 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes * 100)')
    if res_h_ram:
        host_ram_val = float(res_h_ram[0]["value"][1])

    # Envoi périodique du diagnostic par e-mail
    if cycle_counter >= REPORT_INTERVAL_CYCLES:
        logging.info("Génération et envoi du rapport périodique par email...")
        generer_rapport_diagnostic(metrics_report, host_cpu_val, host_ram_val)
        cycle_counter = 0

# ==========================================
# ENTRÉE PRINCIPALE
# ==========================================
if __name__ == "__main__":
    logging.info("==========================================")
    logging.info("DÉMARRAGE DU SCRIPT D'OPTIMISATION DOCKEROPT")
    logging.info("==========================================")
    
    if not SMTP_USER or not SMTP_PASSWORD:
        logging.error("Identifiants SMTP manquants !")
    else:
        confirmation_html = """
        <h3>DockerOpt : Agent d'Optimisation Prêt</h3>
        <p>Le module de supervision et d'auto-remédiation intelligent de DockerOpt a démarré avec succès.</p>
        """
        envoyer_alerte_email("Agent DockerOpt Démarré", confirmation_html)

    try:
        while True:
            analyser_systeme()
            time.sleep(CHECK_INTERVAL_SECONDS)
    except KeyboardInterrupt:
        logging.info("Arrêt de l'agent DockerOpt.")
