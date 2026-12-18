import base64
import datetime
import hashlib
import hmac
import io
import json
import math
import mimetypes
import os
import re
import secrets
import urllib.error
import urllib.request
import warnings
from decimal import Decimal, InvalidOperation
from urllib.parse import urlparse

import psycopg
import qrcode
import boto3
from botocore.exceptions import BotoCoreError, ClientError
from PIL import Image, ImageOps, UnidentifiedImageError
from psycopg.rows import dict_row
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOAD_FOLDER = os.environ.get(
    "UPLOAD_FOLDER", os.path.join(app.root_path, "static", "uploads")
)
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
R2_BUCKET_NAME = os.environ.get("R2_BUCKET_NAME")
R2_ACCOUNT_ID = os.environ.get("R2_ACCOUNT_ID")
R2_ACCESS_KEY_ID = os.environ.get("R2_ACCESS_KEY_ID")
R2_SECRET_ACCESS_KEY = os.environ.get("R2_SECRET_ACCESS_KEY")
R2_SETTINGS = (
    R2_BUCKET_NAME,
    R2_ACCOUNT_ID,
    R2_ACCESS_KEY_ID,
    R2_SECRET_ACCESS_KEY,
)
if any(R2_SETTINGS) and not all(R2_SETTINGS):
  raise RuntimeError(
      "Les variables R2_BUCKET_NAME, R2_ACCOUNT_ID, R2_ACCESS_KEY_ID et "
      "R2_SECRET_ACCESS_KEY doivent toutes être définies."
  )
R2_ENABLED = all(R2_SETTINGS)
R2_CLIENT = (
    boto3.client(
        "s3",
        endpoint_url=f"https://{R2_ACCOUNT_ID}.r2.cloudflarestorage.com",
        aws_access_key_id=R2_ACCESS_KEY_ID,
        aws_secret_access_key=R2_SECRET_ACCESS_KEY,
        region_name="auto",
    )
    if R2_ENABLED
    else None
)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "true").lower() == "true"
)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

DATABASE_URL = os.environ.get("DATABASE_URL")
APP_BASE_URL = os.environ.get(
    "APP_BASE_URL", "https://suivi-stock.onrender.com"
).rstrip("/")
APP_USERNAME = os.environ.get("APP_USERNAME", "admin")
APP_PASSWORD_HASH = os.environ.get("APP_PASSWORD_HASH")
PASSWORD_HASH_METHOD = "pbkdf2:sha256:600000"
SITE_ENTITIES = ("Locaux tertiaires", "Locaux industriels")

if not app.config["SECRET_KEY"]:
  raise RuntimeError("La variable d'environnement SECRET_KEY doit être définie.")
if len(app.config["SECRET_KEY"]) < 32:
  raise RuntimeError("SECRET_KEY doit contenir au moins 32 caractères.")
if not DATABASE_URL:
  raise RuntimeError("La variable d'environnement DATABASE_URL doit être définie.")

LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <title>Connexion - Suivi Inventaire</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        html { -webkit-text-size-adjust: 100%; }
        @media (max-width: 767px) {
            input { font-size: 16px !important; }
            button { min-height: 44px; }
        }
    </style>
</head>
<body class="min-h-screen bg-slate-50 flex items-center justify-center p-4">
    <main class="w-full max-w-sm bg-white rounded-lg shadow p-6">
        <h1 class="text-lg font-bold text-slate-900 mb-5">Connexion au suivi de stock</h1>
        {% if error %}<p role="alert" class="text-sm text-rose-700 mb-4">{{ error }}</p>{% endif %}
        {% for category, message in get_flashed_messages(with_categories=true) %}
        <p role="status" class="text-sm mb-4 {% if category == 'error' %}text-rose-700{% else %}text-emerald-800{% endif %}">{{ message }}</p>
        {% endfor %}
        <form method="POST" class="space-y-4">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <label class="block text-sm font-medium text-slate-700">
                Identifiant
                <input name="username" autocomplete="username" required class="mt-1 w-full border rounded p-2">
            </label>
            <label class="block text-sm font-medium text-slate-700">
                Mot de passe
                <input type="password" name="password" autocomplete="current-password" required class="mt-1 w-full border rounded p-2">
            </label>
            <button type="submit" class="w-full bg-emerald-900 text-white rounded p-2 font-semibold">Se connecter</button>
        </form>
        <p class="mt-4 text-center text-sm"><a class="text-emerald-800 underline" href="{{ url_for('forgot_password') }}">Créer ou réinitialiser mon mot de passe</a></p>
    </main>
</body>
</html>
"""

PASSWORD_EMAIL_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }} - Suivi Inventaire</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="min-h-screen bg-slate-50 flex items-center justify-center p-4">
    <main class="w-full max-w-sm bg-white rounded-lg shadow p-6">
        <h1 class="text-lg font-bold text-slate-900 mb-4">{{ title }}</h1>
        {% if message %}<p role="status" class="text-sm text-emerald-800 mb-4">{{ message }}</p>{% endif %}
        {% if error %}<p role="alert" class="text-sm text-rose-700 mb-4">{{ error }}</p>{% endif %}
        {% if show_form %}
        <form method="POST" class="space-y-4">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <label class="block text-sm font-medium text-slate-700">
                Adresse e-mail du compte
                <input type="email" name="email" autocomplete="email" required maxlength="254" class="mt-1 w-full border rounded p-2">
            </label>
            <button type="submit" class="w-full bg-emerald-900 text-white rounded p-2 font-semibold">Recevoir un lien</button>
        </form>
        {% endif %}
        <p class="mt-4 text-center text-sm"><a class="text-emerald-800 underline" href="{{ url_for('login') }}">Retour à la connexion</a></p>
    </main>
</body>
</html>
"""

PASSWORD_RESET_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Choisir un mot de passe - Suivi Inventaire</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="min-h-screen bg-slate-50 flex items-center justify-center p-4">
    <main class="w-full max-w-sm bg-white rounded-lg shadow p-6">
        <h1 class="text-lg font-bold text-slate-900 mb-4">Choisir un nouveau mot de passe</h1>
        {% if error %}<p role="alert" class="text-sm text-rose-700 mb-4">{{ error }}</p>{% endif %}
        {% if valid_link %}
        <form method="POST" class="space-y-4">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <label class="block text-sm font-medium text-slate-700">
                Nouveau mot de passe (12 caractères minimum)
                <input type="password" name="password" autocomplete="new-password" minlength="12" required class="mt-1 w-full border rounded p-2">
            </label>
            <label class="block text-sm font-medium text-slate-700">
                Confirmer le mot de passe
                <input type="password" name="password_confirmation" autocomplete="new-password" minlength="12" required class="mt-1 w-full border rounded p-2">
            </label>
            <button type="submit" class="w-full bg-emerald-900 text-white rounded p-2 font-semibold">Enregistrer le mot de passe</button>
        </form>
        {% else %}
        <p class="text-sm text-slate-700">Ce lien est invalide, expiré ou déjà utilisé. Demandez un nouveau lien de réinitialisation.</p>
        <p class="mt-4 text-sm"><a class="text-emerald-800 underline" href="{{ url_for('forgot_password') }}">Demander un nouveau lien</a></p>
        {% endif %}
    </main>
</body>
</html>
"""

SITE_SELECT_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <meta name="theme-color" content="#0b3d2c">
    <title>Choisir un site - Suivi de stock</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="min-h-screen bg-slate-50 font-sans text-slate-800">
    <main class="mx-auto flex min-h-screen w-full max-w-3xl flex-col justify-center px-4 py-10 sm:px-8">
        <div class="mb-8 text-center">
            <p class="text-sm font-bold uppercase tracking-[0.18em] text-emerald-800">Suivi de stock</p>
            <h1 class="mt-2 text-3xl font-extrabold text-slate-900">Choisissez votre site</h1>
            <p class="mt-2 text-sm text-slate-600">Les stocks affichés et les mouvements seront ceux du site sélectionné.</p>
        </div>
        <section class="mb-6 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5">
            <h2 class="text-base font-bold text-slate-900">Rechercher un article sur tous les sites</h2>
            <form method="GET" class="mt-3 flex flex-col gap-2 sm:flex-row">
                <label for="site-article-search" class="sr-only">Désignation ou référence de l’article</label>
                <input id="site-article-search" type="search" name="q" value="{{ search_query }}" placeholder="Désignation ou référence…" class="min-h-12 min-w-0 flex-1 rounded-lg border border-slate-300 px-4 text-base focus:border-emerald-700 focus:outline-none focus:ring-2 focus:ring-emerald-200">
                <button type="submit" class="min-h-12 rounded-lg bg-emerald-800 px-5 py-3 text-sm font-bold text-white hover:bg-emerald-900">Rechercher</button>
            </form>
            {% if search_query %}
            <p class="mt-3 text-xs text-slate-600" role="status" aria-live="polite">{{ search_results|length }} résultat(s) pour « {{ search_query }} »{% if search_results|length == 50 %} — seuls les 50 premiers sont affichés{% endif %}.</p>
            <div class="mt-3 space-y-2">
                {% for item in search_results %}
                <form method="POST" class="m-0">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <input type="hidden" name="site_id" value="{{ item.site_id }}">
                    <input type="hidden" name="article_id" value="{{ item.id }}">
                    <div class="flex flex-col gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="min-w-0">
                            <span class="block truncate text-sm font-bold text-slate-900">{{ item.name }}</span>
                            <span class="mt-1 block text-xs text-slate-600">{{ item.site_entity }} · {{ item.site_name }} · Réf. : {{ item.reference or '—' }} · Stock : {{ item.quantity }}{% if item.location_name %} · {{ item.location_name }}{% endif %}</span>
                        </div>
                        <div class="flex shrink-0 gap-2">
                            <button type="submit" name="action" value="edit" class="min-h-11 flex-1 rounded-lg bg-emerald-800 px-3 py-2 text-xs font-bold text-white hover:bg-emerald-900 sm:flex-none">Ouvrir</button>
                            <button type="submit" name="action" value="exit" class="min-h-11 flex-1 rounded-lg bg-amber-600 px-3 py-2 text-xs font-bold text-white hover:bg-amber-700 sm:flex-none">Faire une sortie</button>
                        </div>
                    </div>
                </form>
                {% else %}
                <p class="rounded-lg bg-slate-50 p-4 text-sm text-slate-600">Aucun article trouvé. Essayez une autre désignation ou référence.</p>
                {% endfor %}
            </div>
            {% endif %}
        </section>
        {% for entity_name in ['Locaux tertiaires', 'Locaux industriels'] %}
        {% set entity_sites = sites|selectattr('entity', 'equalto', entity_name)|list %}
        {% if entity_sites %}
        <section class="mb-5">
        <h2 class="mb-3 text-sm font-bold uppercase tracking-wide text-emerald-900">{{ entity_name }}</h2>
        <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
            {% for site in entity_sites %}
            <form method="POST" class="m-0">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input type="hidden" name="site_id" value="{{ site.id }}">
                <button type="submit" class="flex min-h-32 w-full items-center justify-between rounded-2xl border border-slate-200 bg-white p-6 text-left shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200">
                    <span>
                        <span class="block text-xs font-semibold uppercase tracking-wide text-emerald-800">{{ site.entity }}</span>
                        <span class="mt-1 block text-xl font-extrabold text-slate-900">{{ site.name }}</span>
                    </span>
                    <span class="flex h-11 w-11 items-center justify-center rounded-full bg-emerald-100 text-2xl font-bold text-emerald-900" aria-hidden="true">›</span>
                </button>
            </form>
            {% endfor %}
        </div>
        </section>
        {% endif %}
        {% endfor %}
        {% if not sites %}
        <p class="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-900">Aucun site n’est configuré. Contactez l’administrateur.</p>
        {% endif %}
        <form action="{{ url_for('logout') }}" method="POST" class="mt-8 text-center">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit" class="min-h-11 rounded-lg px-4 py-2 text-sm font-semibold text-slate-600 hover:bg-slate-200">Se déconnecter</button>
        </form>
    </main>
</body>
</html>
"""


def allowed_file(filename):
  return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def read_uploaded_image(filename):
  if R2_ENABLED:
    try:
      response = R2_CLIENT.get_object(Bucket=R2_BUCKET_NAME, Key=filename)
      try:
        image_data = response["Body"].read()
      finally:
        response["Body"].close()
      content_type = response.get("ContentType")
      return image_data, content_type or mimetypes.guess_type(filename)[0]
    except ClientError as error:
      error_code = error.response.get("Error", {}).get("Code")
      status_code = error.response.get("ResponseMetadata", {}).get(
          "HTTPStatusCode"
      )
      if error_code not in {"NoSuchKey", "NotFound", "404"} and status_code != 404:
        app.logger.exception("R2 image retrieval failed for %s", filename)
        abort(502, description="La photo ne peut pas être récupérée depuis R2.")
      local_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
      if not os.path.isfile(local_path):
        return None
      try:
        with open(local_path, "rb") as image_file:
          image_data = image_file.read()
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        R2_CLIENT.put_object(
            Bucket=R2_BUCKET_NAME,
            Key=filename,
            Body=image_data,
            ContentType=content_type,
        )
        return image_data, content_type
      except (OSError, BotoCoreError):
        app.logger.exception("Could not migrate local image to R2: %s", filename)
        abort(502, description="La photo locale n'a pas pu être transférée vers R2.")
    except BotoCoreError:
      app.logger.exception("R2 image retrieval failed for %s", filename)
      abort(502, description="La photo ne peut pas être récupérée depuis R2.")

  local_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
  if not os.path.isfile(local_path):
    return None
  try:
    with open(local_path, "rb") as image_file:
      image_data = image_file.read()
  except OSError:
    app.logger.exception("Local image retrieval failed for %s", filename)
    abort(500, description="La photo locale ne peut pas être lue.")
  return image_data, mimetypes.guess_type(filename)[0]


def store_uploaded_image(filename, image_data, content_type):
  if R2_ENABLED:
    try:
      R2_CLIENT.put_object(
          Bucket=R2_BUCKET_NAME,
          Key=filename,
          Body=image_data,
          ContentType=content_type,
      )
    except BotoCoreError:
      app.logger.exception("R2 image upload failed for %s.", filename)
      abort(502, description="La photo n'a pas pu être enregistrée dans R2.")
    return
  try:
    with open(os.path.join(app.config["UPLOAD_FOLDER"], filename), "wb") as image_file:
      image_file.write(image_data)
  except OSError:
    app.logger.exception("Local image storage failed for %s.", filename)
    abort(500, description="La photo n'a pas pu être enregistrée sur le serveur.")


def optimize_image(image_data, image_format, max_dimension=None):
  with warnings.catch_warnings():
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    image = Image.open(io.BytesIO(image_data))
    image = ImageOps.exif_transpose(image)
    image.load()
  if max_dimension:
    image.thumbnail(
        (max_dimension, max_dimension),
        Image.Resampling.LANCZOS,
    )

  output = io.BytesIO()
  if image_format == "JPEG":
    if image.mode in {"RGBA", "LA"} or "transparency" in image.info:
      rgba = image.convert("RGBA")
      background = Image.new("RGB", rgba.size, "white")
      background.paste(rgba, mask=rgba.getchannel("A"))
      image = background
    else:
      image = image.convert("RGB")
    image.save(
        output, format="JPEG", quality=82, optimize=True, progressive=True
    )
  elif image_format == "WEBP":
    image.save(output, format="WEBP", quality=82, method=6)
  else:
    image.save(output, format="PNG", optimize=True, compress_level=8)
  return output.getvalue()


def image_response(image_data, content_type):
  response = app.response_class(
      image_data,
      mimetype=content_type or "application/octet-stream",
      direct_passthrough=False,
  )
  response.headers["Cache-Control"] = "private, max-age=31536000, immutable"
  response.set_etag(hashlib.sha256(image_data).hexdigest())
  response.make_conditional(request)
  return response


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
  if "/" in filename or "\\" in filename or filename in {".", ".."}:
    abort(404)
  variant = request.args.get("variant", "")
  if variant not in {"", "thumb"}:
    abort(400, description="Format de photo demandé invalide.")
  if variant == "thumb":
    thumbnail_filename = f"{filename}.thumb.jpg"
    stored_thumbnail = read_uploaded_image(thumbnail_filename)
    if stored_thumbnail is None:
      source = read_uploaded_image(filename)
      if source is None:
        abort(404)
      try:
        thumbnail_data = optimize_image(source[0], "JPEG", max_dimension=360)
      except (
          UnidentifiedImageError,
          OSError,
          Image.DecompressionBombError,
          Image.DecompressionBombWarning,
      ):
        app.logger.exception("Could not create image thumbnail for %s.", filename)
        abort(502, description="La vignette de la photo n'a pas pu être créée.")
      store_uploaded_image(thumbnail_filename, thumbnail_data, "image/jpeg")
      return image_response(thumbnail_data, "image/jpeg")
    return image_response(stored_thumbnail[0], "image/jpeg")

  image = read_uploaded_image(filename)
  if image is None:
    abort(404)
  return image_response(image[0], image[1])


def save_uploaded_image(upload):
  if not upload or not upload.filename:
    return None
  if not allowed_file(upload.filename):
    abort(400, description="Format d'image non autorisé.")
  image_data = upload.read()
  try:
    with warnings.catch_warnings():
      warnings.simplefilter("error", Image.DecompressionBombWarning)
      image = Image.open(io.BytesIO(image_data))
      image_format = image.format
      image.verify()
  except (
      UnidentifiedImageError,
      OSError,
      Image.DecompressionBombError,
      Image.DecompressionBombWarning,
  ):
    abort(400, description="Le fichier envoyé n'est pas une image valide.")
  expected_formats = {"png": "PNG", "jpg": "JPEG", "jpeg": "JPEG", "webp": "WEBP"}
  extension = upload.filename.rsplit(".", 1)[1].lower()
  if image_format != expected_formats[extension]:
    abort(400, description="L'extension ne correspond pas au format de l'image.")
  filename = f"art_{secrets.token_hex(8)}_{secure_filename(upload.filename)}"
  try:
    optimized_data = optimize_image(image_data, image_format, max_dimension=1600)
    thumbnail_data = optimize_image(image_data, "JPEG", max_dimension=360)
  except (
      UnidentifiedImageError,
      OSError,
      Image.DecompressionBombError,
      Image.DecompressionBombWarning,
  ):
    abort(400, description="La photo n'a pas pu être optimisée.")
  content_type = f"image/{'jpeg' if extension in {'jpg', 'jpeg'} else extension}"
  store_uploaded_image(filename, optimized_data, content_type)
  store_uploaded_image(f"{filename}.thumb.jpg", thumbnail_data, "image/jpeg")
  return filename


def article_qr_code_data(article_url):
  qr_code = qrcode.QRCode(
      version=None,
      error_correction=qrcode.constants.ERROR_CORRECT_M,
      box_size=10,
      border=4,
  )
  qr_code.add_data(article_url)
  qr_code.make(fit=True)
  image = qr_code.make_image(fill_color="black", back_color="white")
  image_buffer = io.BytesIO()
  image.save(image_buffer, format="PNG")
  encoded_image = base64.b64encode(image_buffer.getvalue()).decode("ascii")
  return f"data:image/png;base64,{encoded_image}"


def form_integer(field, default=None, minimum=None):
  value = request.form.get(field)
  if value in (None, ""):
    if default is not None:
      return default
    abort(400, description=f"Le champ {field} est obligatoire.")
  try:
    result = int(value)
  except (TypeError, ValueError):
    abort(400, description=f"Le champ {field} doit être un nombre entier.")
  if minimum is not None and result < minimum:
    abort(400, description=f"Le champ {field} doit être supérieur ou égal à {minimum}.")
  return result


def optional_integer(value, field):
  if value in (None, ""):
    return None
  try:
    result = int(value)
  except (TypeError, ValueError):
    abort(400, description=f"Le champ {field} doit être un nombre entier.")
  if result < 1:
    abort(400, description=f"Le champ {field} doit être supérieur à zéro.")
  return result


def form_price(field="price"):
  value = request.form.get(field, "0")
  try:
    result = float(value or 0)
  except (TypeError, ValueError):
    abort(400, description="Le prix doit être un nombre valide.")
  if not math.isfinite(result) or result < 0:
    abort(400, description="Le prix doit être positif ou nul.")
  return result


def is_usable_password_hash(password_hash):
  if not isinstance(password_hash, str):
    return False
  parts = password_hash.split("$", 2)
  if len(parts) != 3 or not parts[1] or not re.fullmatch(r"[0-9a-f]+", parts[2]):
    return False
  method_parts = parts[0].split(":")
  if method_parts[0] == "pbkdf2":
    return (
        len(method_parts) == 3
        and method_parts[1] == "sha256"
        and method_parts[2].isdigit()
    )
  if method_parts[0] == "scrypt":
    return len(method_parts) == 4 and all(part.isdigit() for part in method_parts[1:])
  return False


def verify_password(password_hash, password):
  try:
    return check_password_hash(password_hash, password)
  except (TypeError, ValueError) as error:
    app.logger.warning("Rejected malformed stored password hash: %s", error)
    return False


def hash_password(password):
  return generate_password_hash(password, method=PASSWORD_HASH_METHOD)


def brevo_configuration():
  api_key = os.environ.get("BREVO_API_KEY", "").strip()
  sender_email = os.environ.get("BREVO_SENDER_EMAIL", "").strip()
  sender_name = os.environ.get("BREVO_SENDER_NAME", "Suivi de stock").strip()
  if not api_key or not sender_email:
    raise RuntimeError(
        "Configurez BREVO_API_KEY et BREVO_SENDER_EMAIL pour activer l'envoi d'e-mails."
    )
  if not is_valid_email_address(sender_email):
    raise RuntimeError("BREVO_SENDER_EMAIL doit être une adresse e-mail valide.")
  if not sender_name:
    raise RuntimeError("BREVO_SENDER_NAME ne peut pas être vide.")
  return {
      "api_key": api_key,
      "sender_email": sender_email,
      "sender_name": sender_name,
  }


def mail_sending_enabled():
  try:
    brevo_configuration()
  except RuntimeError:
    return False
  return True


def send_password_email(recipient, username, reset_url, action):
  config = brevo_configuration()
  payload = {
      "sender": {
          "name": config["sender_name"],
          "email": config["sender_email"],
      },
      "to": [{"email": recipient, "name": username}],
      "subject": "Suivi de stock - " + action,
      "textContent": (
          f"Bonjour {username},\n\n"
          f"Utilisez le lien ci-dessous pour {action.lower()} votre mot de passe :\n"
          f"{reset_url}\n\n"
          "Ce lien est valable une heure et ne peut être utilisé qu'une seule fois.\n"
          "Si vous n'êtes pas à l'origine de cette demande, ignorez ce message.\n\n"
          "L'équipe Suivi de stock"
      ),
  }
  api_request = urllib.request.Request(
      "https://api.brevo.com/v3/smtp/email",
      data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
      headers={
          "accept": "application/json",
          "api-key": config["api_key"],
          "content-type": "application/json",
      },
      method="POST",
  )
  try:
    with urllib.request.urlopen(api_request, timeout=15) as response:
      if response.status not in {200, 201, 202}:
        raise RuntimeError(
            f"Brevo API returned unexpected HTTP status {response.status}."
        )
  except urllib.error.HTTPError as error:
    try:
      response_body = json.loads(error.read().decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
      response_body = {}
    error_code = response_body.get("code") if isinstance(response_body, dict) else None
    details = f", code {error_code}" if error_code else ""
    raise RuntimeError(
        f"Brevo API rejected the email (HTTP {error.code}{details})."
    ) from error


def issue_password_link(user_id, recipient, username, action):
  brevo_configuration()
  base_url = urlparse(APP_BASE_URL)
  if (
      base_url.scheme != "https"
      or not base_url.netloc
      or base_url.username
      or base_url.password
      or base_url.query
      or base_url.fragment
  ):
    raise RuntimeError("APP_BASE_URL doit être une adresse HTTPS publique valide.")
  token = secrets.token_urlsafe(32)
  token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
  db = get_db()
  cur = db.cursor()
  cur.execute(
      """
          SELECT id FROM password_reset_tokens
          WHERE user_id = %s
            AND used_at IS NULL
            AND created_at >= CURRENT_TIMESTAMP - INTERVAL '1 minute'
          LIMIT 1
      """,
      (user_id,),
  )
  if cur.fetchone():
    cur.close()
    return False

  cur.execute(
      "DELETE FROM password_reset_tokens WHERE expires_at <= CURRENT_TIMESTAMP OR used_at IS NOT NULL"
  )
  cur.execute("DELETE FROM password_reset_tokens WHERE user_id = %s", (user_id,))
  cur.execute(
      """
          INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
          VALUES (%s, %s, CURRENT_TIMESTAMP + INTERVAL '1 hour')
      """,
      (user_id, token_hash),
  )
  db.commit()
  cur.close()

  reset_url = APP_BASE_URL + url_for("reset_password", token=token)
  try:
    send_password_email(recipient, username, reset_url, action)
  except (RuntimeError, OSError):
    cur = db.cursor()
    cur.execute(
        "DELETE FROM password_reset_tokens WHERE token_hash = %s",
        (token_hash,),
    )
    db.commit()
    cur.close()
    raise
  return True


def is_valid_email_address(value):
  return (
      isinstance(value, str)
      and len(value) <= 254
      and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value) is not None
  )


def csrf_token():
  token = session.get("_csrf_token")
  if token is None:
    token = secrets.token_urlsafe(32)
    session["_csrf_token"] = token
  return token


app.jinja_env.globals["csrf_token"] = csrf_token


def login_session_token_hash():
  token = session.get("_login_session_id")
  if not token:
    return None
  return hashlib.sha256(token.encode("utf-8")).hexdigest()


def register_login_session(user_id, username):
  token = secrets.token_urlsafe(32)
  session["_login_session_id"] = token
  cur = get_db().cursor()
  cur.execute(
      """
          INSERT INTO user_login_sessions
              (user_id, username, session_token_hash)
          VALUES (%s, %s, %s)
      """,
      (user_id, username, hashlib.sha256(token.encode("utf-8")).hexdigest()),
  )
  get_db().commit()
  cur.close()


def update_login_session_activity(user_id, username):
  token_hash = login_session_token_hash()
  if token_hash is None:
    register_login_session(user_id, username)
    return True

  cur = get_db().cursor()
  cur.execute(
      """
          UPDATE user_login_sessions
          SET last_activity_at = CURRENT_TIMESTAMP
          WHERE session_token_hash = %s
            AND user_id = %s
            AND logged_out_at IS NULL
          RETURNING id
      """,
      (token_hash, user_id),
  )
  updated = cur.fetchone() is not None
  get_db().commit()
  cur.close()
  return updated


def close_login_session():
  token_hash = login_session_token_hash()
  if token_hash is None:
    return
  cur = get_db().cursor()
  cur.execute(
      """
          UPDATE user_login_sessions
          SET logged_out_at = CURRENT_TIMESTAMP,
              last_activity_at = CURRENT_TIMESTAMP
          WHERE session_token_hash = %s
            AND logged_out_at IS NULL
      """,
      (token_hash,),
  )
  get_db().commit()
  cur.close()


@app.before_request
def protect_requests():
  public_endpoints = {"login", "forgot_password", "reset_password"}
  if request.endpoint not in public_endpoints and not session.get("authenticated"):
    next_url = request.full_path if request.query_string else request.path
    return redirect(url_for("login", next=next_url))
  if request.endpoint not in public_endpoints and session.get("authenticated"):
    cur = get_db().cursor()
    cur.execute(
        "SELECT id, username, role FROM users WHERE id = %s AND active = TRUE",
        (session.get("user_id"),),
    )
    g.current_user = cur.fetchone()
    cur.close()
    if g.current_user is None:
      close_login_session()
      session.clear()
      return redirect(url_for("login"))
    if not update_login_session_activity(
        g.current_user["id"], g.current_user["username"]
    ):
      session.clear()
      return redirect(url_for("login"))
    if request.endpoint == "entry_form" and request.args.get("site_id"):
      qr_site_id = optional_integer(request.args.get("site_id"), "site_id")
      qr_article_id = optional_integer(
          request.args.get("article_id"), "article_id"
      )
      cur = get_db().cursor()
      cur.execute(
          "SELECT id FROM articles WHERE id = %s AND site_id = %s",
          (qr_article_id, qr_site_id),
      )
      qr_article = cur.fetchone()
      cur.close()
      if qr_article:
        session["active_site_id"] = qr_site_id
    if request.endpoint not in {"choose_site", "logout"}:
      active_site_id = optional_integer(
          session.get("active_site_id"), "site_id"
      )
      if active_site_id is None:
        return redirect(url_for("choose_site"))
      cur = get_db().cursor()
      cur.execute(
          "SELECT id, name FROM sites WHERE id = %s",
          (active_site_id,),
      )
      g.current_site = cur.fetchone()
      cur.close()
      if g.current_site is None:
        session.pop("active_site_id", None)
        return redirect(url_for("choose_site"))
  if request.method == "POST":
    submitted_token = request.form.get("csrf_token", "")
    if not submitted_token or not hmac.compare_digest(submitted_token, csrf_token()):
      abort(400, description="Jeton CSRF invalide ou expiré.")


@app.route("/login", methods=["GET", "POST"])
def login():
  error = None
  if request.method == "POST":
    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    cur = get_db().cursor()
    cur.execute(
        "SELECT id, username, password_hash FROM users WHERE username = %s AND active = TRUE",
        (username,),
    )
    user = cur.fetchone()
    cur.close()
    if user and user["password_hash"] and verify_password(user["password_hash"], password):
      if not user["password_hash"].startswith(PASSWORD_HASH_METHOD + "$"):
        cur = get_db().cursor()
        cur.execute(
            "UPDATE users SET password_hash = %s WHERE id = %s",
            (hash_password(password), user["id"]),
        )
        get_db().commit()
        cur.close()
      if session.get("authenticated"):
        close_login_session()
      session.clear()
      session["authenticated"] = True
      session["user_id"] = user["id"]
      register_login_session(user["id"], user["username"])
      csrf_token()
      return redirect(url_for("choose_site"))
    error = "Identifiant ou mot de passe incorrect."
  return render_template_string(LOGIN_TEMPLATE, error=error, csrf_token=csrf_token())


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
  message = None
  if request.method == "POST":
    email = request.form.get("email", "").strip().lower()
    if is_valid_email_address(email):
      cur = get_db().cursor()
      cur.execute(
          "SELECT id, username, email FROM users WHERE email = %s AND active = TRUE",
          (email,),
      )
      user = cur.fetchone()
      cur.close()
      if user:
        try:
          issue_password_link(
              user["id"],
              user["email"],
              user["username"],
              "Réinitialiser",
          )
        except (RuntimeError, OSError) as error:
          app.logger.warning(
              "Could not deliver a password reset email (%s): %s",
              type(error).__name__,
              error,
          )
    message = (
        "Si cette adresse correspond à un compte actif, un lien sera envoyé "
        "si un envoi est autorisé. Vérifiez également vos courriers indésirables."
    )
  return render_template_string(
      PASSWORD_EMAIL_TEMPLATE,
      title="Créer ou réinitialiser mon mot de passe",
      message=message,
      error=None,
      show_form=True,
      csrf_token=csrf_token(),
  )


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
  token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
  cur = get_db().cursor()
  cur.execute(
      """
          SELECT t.user_id FROM password_reset_tokens t
          JOIN users u ON u.id = t.user_id
          WHERE t.token_hash = %s
            AND t.used_at IS NULL
            AND t.expires_at > CURRENT_TIMESTAMP
            AND u.active = TRUE
      """,
      (token_hash,),
  )
  valid_token = cur.fetchone() is not None
  cur.close()

  if request.method == "POST" and valid_token:
    password = request.form.get("password", "")
    confirmation = request.form.get("password_confirmation", "")
    if len(password) < 12:
      error = "Le mot de passe doit contenir au moins 12 caractères."
    elif password != confirmation:
      error = "Les deux mots de passe ne correspondent pas."
    else:
      db = get_db()
      cur = db.cursor()
      cur.execute(
          """
              UPDATE password_reset_tokens
              SET used_at = CURRENT_TIMESTAMP
              WHERE token_hash = %s
                AND used_at IS NULL
                AND expires_at > CURRENT_TIMESTAMP
              RETURNING user_id
          """,
          (token_hash,),
      )
      token_row = cur.fetchone()
      if token_row is None:
        db.rollback()
        cur.close()
        valid_token = False
        error = None
      else:
        cur.execute(
            """
                UPDATE users SET password_hash = %s
                WHERE id = %s AND active = TRUE
                RETURNING id
            """,
            (hash_password(password), token_row["user_id"]),
        )
        if cur.fetchone() is None:
          db.rollback()
          cur.close()
          valid_token = False
          error = None
        else:
          cur.execute(
              "DELETE FROM password_reset_tokens WHERE user_id = %s",
              (token_row["user_id"],),
          )
          db.commit()
          cur.close()
          close_login_session()
          session.clear()
          flash("Votre mot de passe a été enregistré. Vous pouvez vous connecter.", "success")
          response = redirect(url_for("login"))
          response.headers["Cache-Control"] = "no-store"
          response.headers["Referrer-Policy"] = "no-referrer"
          return response
  else:
    error = None

  response = app.make_response(render_template_string(
      PASSWORD_RESET_TEMPLATE,
      valid_link=valid_token,
      error=error,
      csrf_token=csrf_token(),
  ))
  response.headers["Cache-Control"] = "no-store"
  response.headers["Referrer-Policy"] = "no-referrer"
  return response


@app.route("/logout", methods=["POST"])
def logout():
  close_login_session()
  session.clear()
  return redirect(url_for("login"))


@app.route("/select-site", methods=["GET", "POST"])
def choose_site():
  db = get_db()
  cur = db.cursor()
  if request.method == "POST":
    site_id = form_integer("site_id", minimum=1)
    article_id = optional_integer(request.form.get("article_id"), "article_id")
    action = request.form.get("action", "edit")
    if article_id:
      if action not in {"edit", "exit"}:
        cur.close()
        abort(400, description="Action de recherche invalide.")
      cur.execute(
          "SELECT site_id AS id FROM articles WHERE id = %s AND site_id = %s",
          (article_id, site_id),
      )
    else:
      cur.execute("SELECT id FROM sites WHERE id = %s", (site_id,))
    site = cur.fetchone()
    if site is None:
      cur.close()
      abort(400, description="Le site ou l’article sélectionné n’existe pas.")
    session["active_site_id"] = site["id"]
    cur.close()
    if article_id:
      if action == "exit":
        return redirect(
            url_for("stock_exit", method="qr", article_id=article_id)
        )
      return redirect(url_for("edit_article", id=article_id))
    return redirect(url_for("home"))
  search_query = request.args.get("q", "").strip()
  search_results = []
  if search_query:
    search_terms = search_query.split()
    conditions = []
    params = []
    for term in search_terms:
      escaped_term = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
      conditions.append(
          "(a.name ILIKE %s OR COALESCE(a.reference, '') ILIKE %s)"
      )
      params.extend([f"%{escaped_term}%", f"%{escaped_term}%"])
    cur.execute(
        """
            SELECT a.id, a.site_id, a.name, a.reference, a.quantity,
                   s.name AS site_name, s.entity AS site_entity,
                   COALESCE(l.name, equipment_location.name) AS location_name
            FROM articles a
            JOIN sites s ON s.id = a.site_id
            LEFT JOIN locations l ON l.id = a.location_id
            LEFT JOIN equipment e ON e.id = a.equipment_id
            LEFT JOIN locations equipment_location ON equipment_location.id = e.location_id
            WHERE a.archived_at IS NULL AND
        """ + " AND ".join(conditions) + """
            ORDER BY s.name, a.name, a.id
            LIMIT 50
        """,
        params,
    )
    search_results = cur.fetchall()
  cur.execute("SELECT id, name, entity FROM sites ORDER BY entity, name")
  sites = cur.fetchall()
  cur.close()
  return render_template_string(
      SITE_SELECT_TEMPLATE,
      sites=sites,
      search_query=search_query,
      search_results=search_results,
  )


def require_admin():
  current_user = getattr(g, "current_user", None)
  if not current_user or current_user["role"] != "admin":
    abort(403)


def validate_site_assignment(cursor, table, record_id, field_name):
  if record_id is None:
    return
  if table not in {"locations", "equipment"}:
    raise ValueError("Unsupported site assignment table.")
  cursor.execute(
      f"SELECT id FROM {table} WHERE id = %s AND site_id = %s",
      (record_id, g.current_site["id"]),
  )
  if cursor.fetchone() is None:
    abort(400, description=f"{field_name} doit appartenir au site sélectionné.")


def get_db():
  if "db" not in g:
    g.db = psycopg.connect(DATABASE_URL, row_factory=dict_row)
  return g.db


@app.teardown_appcontext
def close_connection(_exception):
  db = g.pop("db", None)
  if db is not None:
    db.close()


def init_db():
  if not DATABASE_URL:
    return
  conn = psycopg.connect(DATABASE_URL, row_factory=dict_row)
  conn.autocommit = True
  cursor = conn.cursor(row_factory=dict_row)
  cursor.execute("""
        CREATE TABLE IF NOT EXISTS sites (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            entity TEXT NOT NULL DEFAULT 'Locaux tertiaires',
            CONSTRAINT sites_entity_check
                CHECK (entity IN ('Locaux tertiaires', 'Locaux industriels'))
        );
        CREATE TABLE IF NOT EXISTS locations (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS equipment (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL,
            location_id INTEGER REFERENCES locations(id) ON DELETE SET NULL
        );
        CREATE TABLE IF NOT EXISTS articles (
            id SERIAL PRIMARY KEY,
            reference TEXT,
            name TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            price REAL DEFAULT 0.0,
            is_estimated_price INTEGER DEFAULT 0,
            min_threshold INTEGER DEFAULT 2,
            supplier TEXT,
            invoice_number TEXT,
            entry_date DATE,
            location_id INTEGER REFERENCES locations(id) ON DELETE SET NULL,
            equipment_id INTEGER REFERENCES equipment(id) ON DELETE SET NULL,
            image_filename TEXT,
            archived_at TIMESTAMPTZ,
            CONSTRAINT articles_archived_stock_zero
                CHECK (archived_at IS NULL OR quantity = 0)
        );
        CREATE TABLE IF NOT EXISTS movements (
            id SERIAL PRIMARY KEY,
            article_id INTEGER REFERENCES articles(id) ON DELETE SET NULL,
            type TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            unit_price REAL,
            unit_price_estimated BOOLEAN,
            supplier TEXT,
            invoice_number TEXT,
            reason TEXT,
            date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            email TEXT,
            password_hash TEXT,
            role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
            active BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
    """)
  cursor.execute("SELECT pg_advisory_lock(73401219078123::bigint)")
  try:
    cursor.execute("""
          INSERT INTO sites (name)
          VALUES ('HOTEL'), ('CAMPING'), ('MYR'), ('BERGERIE')
          ON CONFLICT (name) DO NOTHING;
          ALTER TABLE sites
              ADD COLUMN IF NOT EXISTS entity TEXT NOT NULL DEFAULT 'Locaux tertiaires';
          UPDATE sites
          SET entity = 'Locaux tertiaires'
          WHERE entity IS NULL OR entity NOT IN ('Locaux tertiaires', 'Locaux industriels');
          DO $$
          BEGIN
              IF NOT EXISTS (
                  SELECT 1 FROM pg_constraint
                  WHERE conname = 'sites_entity_check'
                    AND conrelid = 'sites'::regclass
              ) THEN
                  ALTER TABLE sites ADD CONSTRAINT sites_entity_check
                      CHECK (entity IN ('Locaux tertiaires', 'Locaux industriels'));
              END IF;
          END;
          $$;
          ALTER TABLE locations
              ADD COLUMN IF NOT EXISTS site_id INTEGER REFERENCES sites(id) ON DELETE RESTRICT;
          ALTER TABLE equipment
              ADD COLUMN IF NOT EXISTS site_id INTEGER REFERENCES sites(id) ON DELETE RESTRICT;
          ALTER TABLE articles
              ADD COLUMN IF NOT EXISTS site_id INTEGER REFERENCES sites(id) ON DELETE RESTRICT;
          ALTER TABLE articles
              ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
          DO $$
          BEGIN
              IF NOT EXISTS (
                  SELECT 1 FROM pg_constraint
                  WHERE conname = 'articles_archived_stock_zero'
                    AND conrelid = 'articles'::regclass
              ) THEN
                  ALTER TABLE articles ADD CONSTRAINT articles_archived_stock_zero
                      CHECK (archived_at IS NULL OR quantity = 0);
              END IF;
          END;
          $$;
          UPDATE locations
          SET site_id = (SELECT id FROM sites WHERE name = 'HOTEL')
          WHERE site_id IS NULL;
          UPDATE equipment
          SET site_id = (SELECT id FROM sites WHERE name = 'HOTEL')
          WHERE site_id IS NULL;
          UPDATE articles
          SET site_id = (SELECT id FROM sites WHERE name = 'HOTEL')
          WHERE site_id IS NULL;
          ALTER TABLE locations ALTER COLUMN site_id SET NOT NULL;
          ALTER TABLE equipment ALTER COLUMN site_id SET NOT NULL;
          ALTER TABLE articles ALTER COLUMN site_id SET NOT NULL;
          CREATE INDEX IF NOT EXISTS idx_articles_site_id ON articles (site_id);
          CREATE INDEX IF NOT EXISTS idx_locations_site_id ON locations (site_id);
          CREATE INDEX IF NOT EXISTS idx_equipment_site_id ON equipment (site_id);
      """)
  finally:
    cursor.execute("SELECT pg_advisory_unlock(73401219078123::bigint)")
  cursor.execute("SELECT pg_advisory_lock(73401219078123::bigint)")
  try:
    cursor.execute("SELECT COUNT(*) AS count FROM users")
    if cursor.fetchone()["count"] == 0:
      if not APP_PASSWORD_HASH:
        raise RuntimeError(
            "La base ne contient aucun utilisateur. Définissez APP_PASSWORD_HASH "
            "pour initialiser le compte administrateur."
        )
      if not is_usable_password_hash(APP_PASSWORD_HASH):
        raise RuntimeError(
            "APP_PASSWORD_HASH est invalide. Générez-le avec Werkzeug en utilisant "
            "la méthode pbkdf2:sha256."
        )
      if not APP_USERNAME.strip():
        raise RuntimeError("APP_USERNAME ne peut pas être vide.")
      cursor.execute(
          """
              INSERT INTO users (username, password_hash, role)
              VALUES (%s, %s, 'admin')
              ON CONFLICT (username) DO NOTHING
          """,
          (APP_USERNAME.strip().lower(), APP_PASSWORD_HASH),
      )
    elif APP_PASSWORD_HASH and APP_USERNAME.strip():
      cursor.execute(
          "SELECT id, password_hash FROM users WHERE username = %s AND role = 'admin'",
          (APP_USERNAME.strip().lower(),),
      )
      admin_user = cursor.fetchone()
      if (
          admin_user
          and not is_usable_password_hash(admin_user["password_hash"])
          and is_usable_password_hash(APP_PASSWORD_HASH)
      ):
        cursor.execute(
            "UPDATE users SET password_hash = %s WHERE id = %s",
            (APP_PASSWORD_HASH, admin_user["id"]),
        )
        app.logger.warning(
            "Replaced malformed password hash for the configured administrator."
        )
  finally:
    cursor.execute("SELECT pg_advisory_unlock(73401219078123::bigint)")
  cursor.execute("""
        ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT;
        ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique
            ON users (email) WHERE email IS NOT NULL;
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id SERIAL PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TIMESTAMPTZ NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            used_at TIMESTAMPTZ
        );
        CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user_created
            ON password_reset_tokens (user_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS user_login_sessions (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            username TEXT NOT NULL,
            session_token_hash TEXT NOT NULL UNIQUE,
            login_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_activity_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            logged_out_at TIMESTAMPTZ
        );
        CREATE INDEX IF NOT EXISTS idx_user_login_sessions_activity
            ON user_login_sessions (last_activity_at DESC);
        ALTER TABLE articles ADD COLUMN IF NOT EXISTS min_threshold INTEGER DEFAULT 2;
        ALTER TABLE articles ADD COLUMN IF NOT EXISTS supplier TEXT;
        ALTER TABLE articles ADD COLUMN IF NOT EXISTS invoice_number TEXT;
        ALTER TABLE articles ADD COLUMN IF NOT EXISTS entry_date DATE;
        ALTER TABLE movements ADD COLUMN IF NOT EXISTS supplier TEXT;
        ALTER TABLE movements ADD COLUMN IF NOT EXISTS invoice_number TEXT;
        ALTER TABLE movements ADD COLUMN IF NOT EXISTS unit_price REAL;
        ALTER TABLE movements ADD COLUMN IF NOT EXISTS unit_price_estimated BOOLEAN;
        ALTER TABLE movements ADD COLUMN IF NOT EXISTS performed_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
        CREATE INDEX IF NOT EXISTS idx_movements_date_id
            ON movements (date DESC, id DESC);
        CREATE INDEX IF NOT EXISTS idx_movements_article_date_id
            ON movements (article_id, date DESC, id DESC);
    """)
  cursor.execute("SELECT pg_advisory_lock(73401219078123::bigint)")
  try:
    cursor.execute("""
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'movements_article_id_fkey'
                  AND conrelid = 'movements'::regclass
                  AND confdeltype <> 'n'
            ) THEN
                ALTER TABLE movements DROP CONSTRAINT movements_article_id_fkey;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'movements_article_id_fkey'
                  AND conrelid = 'movements'::regclass
            ) THEN
                ALTER TABLE movements ADD CONSTRAINT movements_article_id_fkey
                    FOREIGN KEY (article_id) REFERENCES articles(id) ON DELETE SET NULL;
            END IF;
        END;
        $$;
    """)
  finally:
    cursor.execute("SELECT pg_advisory_unlock(73401219078123::bigint)")
  cursor.close()
  conn.close()


with app.app_context():
  init_db()


# --- LAYOUT UNIFIÉ & CHARTE GRAPHIQUE (Vert Sapin Naturel) ---

LAYOUT_HEADER = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <meta name="theme-color" content="#0b3d2c">
    <title>Gestion & Suivi de Stock</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        @media print {
            .no-print { display: none !important; }
            body { background: white !important; font-size: 11px; }
            .print-table { border: 1px solid #CBD5E1 !important; }
            .print-table { min-width: 0 !important; }
            .page-break { page-break-before: always; }
            .qr-print-page { display: block !important; min-height: 0 !important; }
            .qr-print-page > header, .qr-print-page > footer { display: none !important; }
            .qr-print-page > main {
                width: 85mm !important;
                height: 55mm !important;
                max-width: none !important;
                margin: 0 !important;
                padding: 0 !important;
            }
            .qr-print-page > main > div { height: 100%; margin: 0 !important; }
            .qr-print-page > main > div > :not(.article-qr-card) { display: none !important; }
            .article-qr-card {
                box-sizing: border-box !important;
                display: flex !important;
                flex-direction: row !important;
                align-items: center !important;
                justify-content: center !important;
                gap: 4mm !important;
                width: 85mm !important;
                height: 55mm !important;
                padding: 4mm !important;
                border: 0.3mm solid #CBD5E1 !important;
                border-radius: 2mm !important;
                box-shadow: none !important;
                text-align: left !important;
                overflow: hidden !important;
            }
            .article-qr-code {
                flex: none !important;
                width: 30mm !important;
                height: 30mm !important;
                margin: 0 !important;
                padding: 0 !important;
                border: 0 !important;
            }
            .article-qr-code img { width: 30mm !important; height: 30mm !important; }
            .article-qr-photo, .article-qr-photo-placeholder {
                flex: none !important;
                width: 23mm !important;
                height: 30mm !important;
                object-fit: contain !important;
                background: white !important;
            }
            .article-qr-photo-placeholder {
                display: flex !important;
                align-items: center;
                justify-content: center;
                padding: 1mm;
                border: 0.3mm solid #CBD5E1;
                background: #F8FAFC;
                color: #64748B;
                font-size: 6pt;
                text-align: center;
            }
            .article-qr-photo-placeholder[hidden] { display: none !important; }
            .article-qr-details { min-width: 0; flex: 1; overflow-wrap: anywhere; }
            .article-qr-details h2 { font-size: 9pt !important; line-height: 1.15 !important; }
            .article-qr-details .article-reference { font-size: 7pt !important; }
            .article-qr-details .qr-scan-hint { margin-top: 2mm !important; font-size: 6pt !important; }
        }
        .bg-forest { background-color: #0b3d2c; }
        .bg-forest-light { background-color: #124e38; }
        .border-forest { border-color: #0b3d2c; }
        .text-forest { color: #0b3d2c; }
        html { -webkit-text-size-adjust: 100%; scroll-behavior: smooth; }
        body { overflow-x: hidden; }
        input, select, textarea, button { max-width: 100%; }
        button, a, input[type="checkbox"], input[type="file"] { touch-action: manipulation; }
        input[type="checkbox"] { width: 1.25rem; height: 1.25rem; }
        .print-table { min-width: 980px; }
        .overflow-x-auto { -webkit-overflow-scrolling: touch; }
        @media (max-width: 767px) {
            input:not([type="checkbox"]):not([type="file"]), select, textarea {
                font-size: 16px !important;
            }
            button, input[type="submit"], select { min-height: 44px; }
            .print-table { min-width: 920px; }
        }
    </style>
</head>
<body class="bg-slate-50 text-slate-800 font-sans antialiased min-h-screen flex flex-col {{ 'qr-print-page' if print_qr_page|default(false) else '' }}">

    <!-- Header / Navbar Principal -->
    <header class="bg-forest text-white shadow-md border-b border-emerald-900 no-print">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
            <div class="flex flex-col gap-3 py-3 md:flex-row md:items-center md:justify-between md:h-16 md:py-0">
                <div class="flex items-center gap-3">
                    <div class="w-9 h-9 bg-forest-light rounded-lg flex items-center justify-center font-bold text-emerald-300 border border-emerald-700 shadow-inner">
                        🌿
                    </div>
                    <div>
                        <a href="/" class="text-sm font-extrabold tracking-wider uppercase text-white block">SUIVI INVENTAIRE</a>
                        <span class="text-[10px] text-emerald-300 font-medium tracking-wide">CAPITAL IMMOBILISÉ : {{ "%.2f"|format(total_stock_value or 0) }} €</span>
                    </div>
                </div>

                <nav class="grid grid-cols-2 gap-1 sm:flex sm:flex-wrap sm:items-center sm:justify-end sm:gap-1">
                    <a href="{{ url_for('home') }}" class="min-h-11 px-2 sm:px-3.5 py-2 rounded-md text-xs font-semibold transition flex items-center justify-center gap-1.5 text-emerald-100 hover:bg-forest-light hover:text-white">
                        <span aria-hidden="true">⌂</span> Retour au menu principal
                    </a>
                    <a href="{{ url_for('choose_site') }}" class="col-span-2 flex min-h-11 items-center justify-center gap-2 rounded-md border border-emerald-700 px-3 py-2 text-xs font-bold text-white hover:bg-forest-light sm:col-span-1">
                        <span class="text-emerald-200">SITE :</span> {{ g.current_site.name }} <span aria-hidden="true">⌄</span>
                    </a>
                    <span class="col-span-2 text-center px-2 py-1 text-[10px] text-emerald-200 sm:col-span-1">{{ g.current_user.username }}</span>
                    <a href="{{ url_for('entry_form') }}" class="min-h-11 px-2 sm:px-3.5 py-2 rounded-md text-xs font-semibold transition flex items-center justify-center gap-1.5 {% if active_page == 'entry' %}bg-forest-light text-emerald-300 border border-emerald-600 shadow-sm{% else %}text-emerald-100 hover:bg-forest-light hover:text-white{% endif %}">
                        <span>＋</span> Entrée de stock
                    </a>
                    <a href="{{ url_for('stock_exit') }}" class="min-h-11 px-2 sm:px-3.5 py-2 rounded-md text-xs font-semibold transition flex items-center justify-center gap-1.5 {% if active_page == 'exit' %}bg-forest-light text-emerald-300 border border-emerald-600 shadow-sm{% else %}text-emerald-100 hover:bg-forest-light hover:text-white{% endif %}">
                        <span>−</span> Sortie de stock
                    </a>
                    <a href="/stock" class="min-h-11 px-2 sm:px-3.5 py-2 rounded-md text-xs font-semibold transition flex items-center justify-center gap-1.5 {% if active_page == 'stock' %}bg-forest-light text-emerald-300 border border-emerald-600 shadow-sm{% else %}text-emerald-100 hover:bg-forest-light hover:text-white{% endif %}">
                        <span>📊</span> Suivi & Rapport
                    </a>
                    <a href="/movements" class="min-h-11 px-2 sm:px-3.5 py-2 rounded-md text-xs font-semibold transition flex items-center justify-center gap-1.5 {% if active_page == 'movements' %}bg-forest-light text-emerald-300 border border-emerald-600 shadow-sm{% else %}text-emerald-100 hover:bg-forest-light hover:text-white{% endif %}">
                        <span>🧾</span> Mouvements
                    </a>
                    <a href="/monthly-close" class="min-h-11 px-2 sm:px-3.5 py-2 rounded-md text-xs font-semibold transition flex items-center justify-center gap-1.5 {% if active_page == 'monthly_close' %}bg-forest-light text-emerald-300 border border-emerald-600 shadow-sm{% else %}text-emerald-100 hover:bg-forest-light hover:text-white{% endif %}">
                        <span>📅</span> Clôture mensuelle
                    </a>
                    <a href="/settings" class="min-h-11 px-2 sm:px-3.5 py-2 rounded-md text-xs font-semibold transition flex items-center justify-center gap-1.5 {% if active_page == 'settings' %}bg-forest-light text-emerald-300 border border-emerald-600 shadow-sm{% else %}text-emerald-100 hover:bg-forest-light hover:text-white{% endif %}">
                        <span>⚙️</span> Réglages
                    </a>
                    <form action="{{ url_for('logout') }}" method="POST" class="col-span-2 sm:col-span-1">
                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                        <button class="w-full min-h-11 px-3 py-2 rounded-md text-xs font-semibold text-emerald-100 hover:bg-forest-light">Déconnexion</button>
                    </form>
                </nav>
            </div>
        </div>
    </header>

    <main class="flex-grow max-w-7xl w-full min-w-0 mx-auto p-3 sm:p-6 lg:p-8">
"""

LAYOUT_FOOTER = """
    </main>
    <footer class="bg-forest text-emerald-300/70 text-[11px] py-4 border-t border-emerald-900 text-center no-print mt-auto">
        Système de Gestion de Stock & Operations | Facility Management
    </footer>
</body>
</html>
"""

DASHBOARD_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <div class="mx-auto max-w-5xl space-y-5">
        <section class="rounded-2xl bg-forest p-5 text-white shadow-sm sm:p-7">
            <p class="text-xs font-bold uppercase tracking-[0.18em] text-emerald-200">Tableau de bord</p>
            <h1 class="mt-1 text-2xl font-extrabold sm:text-3xl">Site {{ g.current_site.name }}</h1>
            <p class="mt-2 text-sm text-emerald-100">Choisissez une action pour gérer les stocks de ce site.</p>
            <div class="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-3">
                <div class="rounded-xl border border-emerald-700 bg-emerald-950/30 p-3">
                    <p class="text-[11px] font-semibold uppercase text-emerald-200">Articles</p>
                    <p class="mt-1 text-2xl font-extrabold">{{ article_count }}</p>
                </div>
                <div class="rounded-xl border border-emerald-700 bg-emerald-950/30 p-3">
                    <p class="text-[11px] font-semibold uppercase text-emerald-200">En rupture</p>
                    <p class="mt-1 text-2xl font-extrabold">{{ out_of_stock_count }}</p>
                </div>
                <div class="col-span-2 rounded-xl border border-emerald-700 bg-emerald-950/30 p-3 sm:col-span-1">
                    <p class="text-[11px] font-semibold uppercase text-emerald-200">Valeur du stock</p>
                    <p class="mt-1 text-xl font-extrabold">{{ "%.2f"|format(total_stock_value) }} €</p>
                </div>
            </div>
        </section>

        <nav class="grid grid-cols-2 gap-3 sm:grid-cols-3" aria-label="Actions principales">
            <a href="{{ url_for('stock_view') }}" class="flex min-h-32 flex-col justify-between rounded-2xl border border-slate-200 bg-white p-4 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200 sm:min-h-40 sm:p-5">
                <span class="text-3xl" aria-hidden="true">📦</span><span class="text-base font-extrabold text-slate-900">Consulter le stock</span>
            </a>
            <a href="{{ url_for('entry_form') }}" class="flex min-h-32 flex-col justify-between rounded-2xl border border-slate-200 bg-white p-4 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200 sm:min-h-40 sm:p-5">
                <span class="text-3xl" aria-hidden="true">＋</span><span class="text-base font-extrabold text-slate-900">Entrée de stock</span>
            </a>
            <a href="{{ url_for('stock_exit') }}" class="flex min-h-32 flex-col justify-between rounded-2xl border border-slate-200 bg-white p-4 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200 sm:min-h-40 sm:p-5">
                <span class="text-3xl" aria-hidden="true">−</span><span class="text-base font-extrabold text-slate-900">Sortie de stock</span>
            </a>
            <a href="{{ url_for('movement_report') }}" class="flex min-h-32 flex-col justify-between rounded-2xl border border-slate-200 bg-white p-4 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200 sm:min-h-40 sm:p-5">
                <span class="text-3xl" aria-hidden="true">🧾</span><span class="text-base font-extrabold text-slate-900">Historique des mouvements</span>
            </a>
            <a href="{{ url_for('monthly_close') }}" class="flex min-h-32 flex-col justify-between rounded-2xl border border-slate-200 bg-white p-4 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200 sm:min-h-40 sm:p-5">
                <span class="text-3xl" aria-hidden="true">📅</span><span class="text-base font-extrabold text-slate-900">Clôture mensuelle</span>
            </a>
            <a href="{{ url_for('stock_print_view') }}" class="flex min-h-32 flex-col justify-between rounded-2xl border border-slate-200 bg-white p-4 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200 sm:min-h-40 sm:p-5">
                <span class="text-3xl" aria-hidden="true">🏷️</span><span class="text-base font-extrabold text-slate-900">Inventaire imprimable</span>
            </a>
            <a href="{{ url_for('settings_view') }}" class="flex min-h-32 flex-col justify-between rounded-2xl border border-slate-200 bg-white p-4 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200 sm:min-h-40 sm:p-5">
                <span class="text-3xl" aria-hidden="true">⚙️</span><span class="text-base font-extrabold text-slate-900">Réglages du site</span>
            </a>
        </nav>
    </div>
"""
    + LAYOUT_FOOTER
)

# --- 1. PAGE DE SAISIE DE DONNÉES ---
OPERATION_CHOICE_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <div class="mx-auto max-w-3xl space-y-5">
        <section class="rounded-xl bg-gradient-to-r from-emerald-950 to-emerald-800 p-5 text-white shadow-md sm:p-7">
            <p class="text-xs font-semibold uppercase tracking-[0.18em] text-emerald-200">Article scanné</p>
            <h1 class="mt-1 text-2xl font-extrabold">{{ selected_article.name }}</h1>
            <p class="mt-2 text-sm text-emerald-100">Référence : {{ selected_article.reference or 'Non renseignée' }} · Stock disponible : {{ selected_article.quantity }}</p>
            <p class="mt-4 text-sm text-emerald-100">Choisissez une opération. Chaque opération s’effectue sur sa propre page.</p>
        </section>
        <div class="grid gap-3 sm:grid-cols-2">
            <a href="{{ url_for('entry_form', article_id=selected_article.id, mode='entry') }}" class="flex min-h-24 items-center gap-4 rounded-xl border border-emerald-200 bg-white p-5 font-bold text-emerald-950 shadow-sm hover:bg-emerald-50">
                <span class="flex h-12 w-12 items-center justify-center rounded-full bg-emerald-100 text-2xl" aria-hidden="true">＋</span>
                <span>Entrée de stock</span>
            </a>
            <a href="{{ url_for('stock_exit', article_id=selected_article.id) }}" class="flex min-h-24 items-center gap-4 rounded-xl border border-amber-200 bg-white p-5 font-bold text-amber-950 shadow-sm hover:bg-amber-50">
                <span class="flex h-12 w-12 items-center justify-center rounded-full bg-amber-100 text-2xl" aria-hidden="true">−</span>
                <span>Sortie de stock</span>
            </a>
        </div>
    </div>
"""
    + LAYOUT_FOOTER
)

ENTRY_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <div class="max-w-5xl mx-auto space-y-6">
        <div class="rounded-xl bg-gradient-to-r from-emerald-950 to-emerald-800 p-5 sm:p-7 text-white shadow-md">
            <p class="text-xs font-semibold uppercase tracking-[0.18em] text-emerald-200">Gestion des mouvements</p>
            <h1 class="mt-1 text-2xl sm:text-3xl font-extrabold">{{ "Entrée de stock" if operation_page == "entry" else "Sortie de stock" }}</h1>
            <p class="mt-2 max-w-2xl text-sm text-emerald-100">{% if operation_page == "entry" %}Enregistrez une réception ou créez une nouvelle fiche article.{% else %}Recherchez l’article à prélever, puis indiquez la quantité et le motif.{% endif %} Chaque mouvement est conservé dans l’historique.</p>
        </div>

        {% if operation_page == 'entry' and preselected_article_found %}
        <section id="existing-entry" class="scroll-mt-4 overflow-hidden rounded-xl border border-emerald-200 bg-white shadow-sm">
            <div class="border-b border-emerald-100 bg-emerald-50 p-4 sm:p-6">
                <h2 class="text-lg font-extrabold text-emerald-950">Entrée de Stock</h2>
                <p class="mt-1 text-sm text-emerald-900">Ajouter une quantité à l’article scanné.</p>
            </div>
            <form action="{{ url_for('movement_entry') }}" method="POST" class="space-y-4 p-4 sm:p-6">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input type="hidden" name="article_id" value="{{ selected_article.id }}">
                <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <label class="block text-sm font-semibold text-slate-700">
                        Quantité à ajouter *
                        <input type="number" name="qty" value="1" min="1" step="1" required class="mt-1 w-full rounded border border-slate-300 p-2.5">
                    </label>
                    <label class="block text-sm font-semibold text-slate-700">
                        Tarif unitaire (€) *
                        <input type="number" name="price" value="{{ '%.2f'|format(selected_article.price or 0) }}" min="0" step="0.01" required class="mt-1 w-full rounded border border-slate-300 p-2.5">
                    </label>
                    <label class="block text-sm font-semibold text-slate-700">
                        Fournisseur
                        <input type="text" name="supplier" value="{{ selected_article.supplier or '' }}" placeholder="Nom du fournisseur" class="mt-1 w-full rounded border border-slate-300 p-2.5">
                    </label>
                    <label class="block text-sm font-semibold text-slate-700">
                        N° de facture (facultatif)
                        <input type="text" name="invoice_number" placeholder="Ex. FAC-2026-99" class="mt-1 w-full rounded border border-slate-300 p-2.5">
                    </label>
                </div>
                <button type="submit" class="min-h-12 w-full rounded-lg bg-emerald-800 px-4 py-3 text-sm font-bold text-white hover:bg-emerald-900">Enregistrer l’Entrée de Stock</button>
            </form>
        </section>
        {% endif %}

        {% if operation_page == 'entry' and not preselected_article_found %}
        <section id="stock-entry" class="scroll-mt-4 overflow-hidden rounded-xl border border-emerald-200 bg-white shadow-sm">
            <div class="flex items-start gap-4 border-b border-emerald-100 bg-emerald-50 p-4 sm:p-6">
                <span class="flex h-11 w-11 shrink-0 items-center justify-center rounded-full bg-emerald-700 text-2xl font-bold text-white" aria-hidden="true">＋</span>
                <div>
                    <h2 class="text-lg font-extrabold text-emerald-950 sm:text-xl">Entrée de Stock</h2>
                    <p class="mt-1 text-sm text-emerald-900">Ajoutez un nouvel article à l’inventaire et renseignez sa quantité initiale.</p>
                </div>
            </div>
            <div class="p-4 sm:p-6">
                <div class="space-y-4">
                    
                    <form action="/add" method="POST" enctype="multipart/form-data" class="space-y-4">
                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                        <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
                            <div class="md:col-span-2">
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Nom de l'article *</label>
                                <input type="text" name="name" required placeholder="ex: Disjoncteur 16A" class="w-full text-xs p-2.5 border border-slate-300 rounded outline-none focus:border-emerald-700">
                            </div>
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Référence</label>
                                <input type="text" name="reference" placeholder="ex: REF-8840" class="w-full text-xs p-2.5 border border-slate-300 rounded outline-none focus:border-emerald-700">
                            </div>
                        </div>

                        <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Quantité initiale *</label>
                                <input type="number" name="quantity" value="1" min="0" required class="w-full text-xs p-2.5 border border-slate-300 rounded font-bold">
                            </div>
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Stock Mini (Alerte) *</label>
                                <input type="number" name="min_threshold" value="2" min="0" required class="w-full text-xs p-2.5 border border-slate-300 rounded font-bold text-rose-600">
                            </div>
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Prix unitaire (€)</label>
                                <input type="number" step="0.01" name="price" value="0.00" required class="w-full text-xs p-2.5 border border-slate-300 rounded">
                            </div>
                            <div class="flex items-end pb-2">
                                <label class="flex items-center gap-2 text-xs text-slate-600 cursor-pointer">
                                    <input type="checkbox" name="is_estimated_price" value="1" class="rounded border-slate-300 text-emerald-800">
                                    <span>Prix estimé</span>
                                </label>
                            </div>
                        </div>

                        <!-- Champs Fournisseur, Facture & Date d'entrée -->
                        <div class="grid grid-cols-1 md:grid-cols-3 gap-4 bg-emerald-50/40 p-3 rounded border border-emerald-100">
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Fournisseur</label>
                                <input type="text" name="supplier" placeholder="ex: Rexel, Leroy Merlin..." class="w-full text-xs p-2 border border-slate-300 rounded bg-white">
                            </div>
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">N° de facture</label>
                                <input type="text" name="invoice_number" placeholder="ex: FAC-2026-99" class="w-full text-xs p-2 border border-slate-300 rounded bg-white">
                            </div>
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Date d'entrée</label>
                                <input type="date" name="entry_date" value="{{ today_date }}" required class="w-full text-xs p-2 border border-slate-300 rounded bg-white font-medium">
                            </div>
                        </div>

                        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Emplacement du stock</label>
                                <select name="location_id" class="w-full text-xs p-2.5 border border-slate-300 rounded bg-white">
                                    <option value="">-- Sélectionner un lieu --</option>
                                    {% for loc in locations %}
                                    <option value="{{ loc.id }}">{{ loc.name }}</option>
                                    {% endfor %}
                                </select>
                            </div>
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Équipement associé</label>
                                <select name="equipment_id" class="w-full text-xs p-2.5 border border-slate-300 rounded bg-white">
                                    <option value="">-- Sélectionner une machine --</option>
                                    {% for eq in equipment %}
                                    <option value="{{ eq.id }}">{{ eq.name }}</option>
                                    {% endfor %}
                                </select>
                            </div>
                        </div>

                        <div>
                            <label for="article-photo" class="mb-2 block text-sm font-bold text-slate-800">Photo de l’article <span class="font-normal text-slate-500">(facultatif)</span></label>
                            <input id="article-photo" type="file" name="photo" accept="image/png,image/jpeg,image/webp" class="peer sr-only">
                            <label for="article-photo" class="flex min-h-28 cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed border-emerald-500 bg-emerald-50/70 px-4 py-5 text-center transition hover:border-emerald-700 hover:bg-emerald-50 peer-focus-visible:outline-none peer-focus-visible:ring-4 peer-focus-visible:ring-emerald-200">
                                <span class="flex h-11 w-11 items-center justify-center rounded-full bg-white text-2xl shadow-sm" aria-hidden="true">📷</span>
                                <span class="font-bold text-emerald-950">Ajouter une photo</span>
                                <span class="text-xs text-slate-600">Touchez pour choisir une image · JPG, PNG ou WEBP · 5 Mo maximum</span>
                            </label>
                            <div id="article-photo-preview" class="mt-3 hidden items-center gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3">
                                <img id="article-photo-image" alt="Aperçu de la photo de l’article" class="h-16 w-16 rounded-md object-cover">
                                <span id="article-photo-name" class="min-w-0 break-all text-sm font-medium text-slate-700"></span>
                            </div>
                        </div>

                        <button type="submit" class="w-full min-h-12 rounded-lg bg-emerald-800 py-3 text-sm font-bold text-white shadow-sm transition hover:bg-emerald-900">
                            Enregistrer l’Entrée de Stock
                        </button>
                    </form>
                </div>
            </div>
        </section>
        {% endif %}

        {% if operation_page == 'exit' %}
        {% if not exit_method %}
        <nav class="grid grid-cols-2 gap-2 sm:grid-cols-4" aria-label="Méthodes de recherche d’article">
            <a href="{{ url_for('stock_exit', method='keyword') }}" class="rounded-lg border border-slate-200 bg-white p-3 text-center text-sm font-bold text-slate-800 shadow-sm hover:border-emerald-600 hover:bg-emerald-50"><span class="block text-xl" aria-hidden="true">⌕</span>Mot-clé</a>
            <a href="{{ url_for('stock_exit', method='qr') }}" class="rounded-lg border border-slate-200 bg-white p-3 text-center text-sm font-bold text-slate-800 shadow-sm hover:border-emerald-600 hover:bg-emerald-50"><span class="block text-xl" aria-hidden="true">▦</span>QR code</a>
            <a href="{{ url_for('stock_exit', method='location') }}" class="rounded-lg border border-slate-200 bg-white p-3 text-center text-sm font-bold text-slate-800 shadow-sm hover:border-emerald-600 hover:bg-emerald-50"><span class="block text-xl" aria-hidden="true">⌖</span>Lieu de stockage</a>
            <a href="{{ url_for('stock_exit', method='equipment') }}" class="rounded-lg border border-slate-200 bg-white p-3 text-center text-sm font-bold text-slate-800 shadow-sm hover:border-emerald-600 hover:bg-emerald-50"><span class="block text-xl" aria-hidden="true">⚙</span>Équipement</a>
        </nav>
        {% else %}
        <a href="{{ url_for('stock_exit') }}" class="inline-flex min-h-11 items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-700 shadow-sm hover:bg-slate-50"><span aria-hidden="true">←</span> Retour au menu Sortie de stock</a>
        {% endif %}

        {% if preselected_article_found %}
        <section class="rounded-xl border border-emerald-300 bg-emerald-50 p-4 shadow-sm" role="status">
            <div class="flex items-center gap-4">
                {% if selected_article.image_filename %}
                <img src="{{ url_for('uploaded_file', filename=selected_article.image_filename, variant='thumb') }}" alt="Photo de {{ selected_article.name }}" loading="lazy" decoding="async" class="h-20 w-20 shrink-0 rounded-lg border border-emerald-200 bg-white object-contain" onerror="this.remove()">
                {% endif %}
                <div>
                    <p class="text-xs font-bold uppercase tracking-wide text-emerald-800">Article sélectionné pour la sortie</p>
                    <p class="mt-1 text-lg font-extrabold text-emerald-950">{{ selected_article.name }}</p>
                    <p class="text-sm text-emerald-900">Réf. : {{ selected_article.reference or '—' }} · Stock disponible : {{ selected_article.quantity }}{% if selected_article.loc_name %} · {{ selected_article.loc_name }}{% endif %}</p>
                </div>
            </div>
        </section>
        {% endif %}

        {% if exit_method == 'keyword' %}
        <section id="exit-keyword" class="scroll-mt-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5">
            <div class="flex items-start gap-3">
                <span class="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-emerald-100 text-xl" aria-hidden="true">⌕</span>
                <div><h2 class="text-base font-bold text-slate-900">1. Rechercher par mot-clé</h2><p class="mt-1 text-sm text-slate-600">Saisissez le nom ou la référence de l’article.</p></div>
            </div>
            <form method="GET" action="{{ url_for('stock_exit') }}" class="mt-3 flex flex-col gap-2 sm:flex-row">
                <input type="hidden" name="method" value="keyword">
                <label for="exit-article-search" class="sr-only">Désignation ou référence de l’article</label>
                <input id="exit-article-search" type="search" name="q" value="{{ search_query }}" placeholder="Ex. siphon, SIDER 135626…" class="min-h-12 min-w-0 flex-1 rounded-lg border border-slate-300 px-4 text-base focus:border-emerald-700 focus:outline-none focus:ring-2 focus:ring-emerald-200">
                <button type="submit" class="min-h-12 rounded-lg bg-emerald-800 px-5 py-3 text-sm font-bold text-white hover:bg-emerald-900">Rechercher</button>
                {% if search_query %}<a href="{{ url_for('stock_exit', method='keyword') }}" class="flex min-h-12 items-center justify-center rounded-lg bg-slate-100 px-5 py-3 text-sm font-semibold text-slate-700 hover:bg-slate-200">Effacer la recherche</a>{% endif %}
            </form>
            {% if search_query %}
            <p class="mt-3 text-xs text-slate-600" role="status" aria-live="polite">{{ search_results|length }} résultat(s) pour « {{ search_query }} »{% if search_results|length == 50 %} — seuls les 50 premiers sont affichés{% endif %}.</p>
            <div class="mt-3 space-y-2">
                {% for item in search_results %}
                <a href="{{ url_for('stock_exit', method='keyword', article_id=item.id, q=search_query) }}#stock-exit" class="flex min-h-14 flex-col gap-2 rounded-xl border border-slate-200 bg-slate-50 p-3 transition hover:border-emerald-700 hover:bg-emerald-50 sm:flex-row sm:items-center sm:justify-between">
                    {% if item.image_filename %}<img src="{{ url_for('uploaded_file', filename=item.image_filename, variant='thumb') }}" alt="Photo de {{ item.name }}" loading="lazy" decoding="async" class="h-16 w-16 shrink-0 self-center rounded-lg border border-slate-200 bg-white object-contain" onerror="this.remove()">{% else %}<span class="flex h-16 w-16 shrink-0 items-center justify-center self-center rounded-lg border border-slate-200 bg-white text-2xl text-slate-300" aria-hidden="true">📦</span>{% endif %}
                    <span class="min-w-0 flex-1">
                        <span class="block truncate text-sm font-bold text-slate-900">{{ item.name }}</span>
                        <span class="mt-1 block text-xs text-slate-600">Réf. : {{ item.reference or '—' }} · Stock : {{ item.quantity }}{% if item.loc_name %} · {{ item.loc_name }}{% endif %}</span>
                    </span>
                    <span class="shrink-0 rounded-lg bg-amber-600 px-4 py-2 text-center text-xs font-bold text-white">Choisir cet article</span>
                </a>
                {% else %}
                <p class="rounded-lg bg-slate-50 p-4 text-sm text-slate-600">Aucun article trouvé. Essayez une autre désignation ou référence.</p>
                {% endfor %}
            </div>
            {% endif %}
        </section>
        {% endif %}

        {% if exit_method == 'qr' %}
        <section id="exit-qr" class="scroll-mt-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5">
            <div class="flex items-start gap-3">
                <span class="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-sky-100 text-xl" aria-hidden="true">▦</span>
                <div><h2 class="text-base font-bold text-slate-900">2. Rechercher par QR code</h2><p class="mt-1 text-sm text-slate-600">Autorisez l’accès à la caméra et placez le QR code de l’article dans le cadre.</p></div>
            </div>
            <button type="button" id="start-qr-scanner" class="mt-4 min-h-11 rounded-lg bg-sky-800 px-4 py-2 text-sm font-bold text-white hover:bg-sky-900">📷 Scanner un QR code</button>
            <div id="qr-reader" class="mt-3 hidden max-w-md overflow-hidden rounded-lg bg-black">
                <video id="qr-video" class="aspect-video w-full object-cover" autoplay muted playsinline></video>
            </div>
            <p id="qr-scan-status" class="mt-2 text-sm text-slate-700" role="status" aria-live="polite"></p>
        </section>
        {% endif %}

        {% if exit_method == 'location' %}
        <section id="exit-location" class="scroll-mt-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5">
            <div class="flex items-start gap-3">
                <span class="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-violet-100 text-xl" aria-hidden="true">⌖</span>
                <div><h2 class="text-base font-bold text-slate-900">3. Rechercher par lieu de stockage</h2><p class="mt-1 text-sm text-slate-600">Choisissez un lieu pour limiter la liste des articles disponibles.</p></div>
            </div>
            <form method="GET" action="{{ url_for('stock_exit') }}" class="mt-3 flex flex-col gap-2 sm:flex-row">
                <input type="hidden" name="method" value="location">
                <label for="exit-location-filter" class="sr-only">Lieu de stockage</label>
                <select id="exit-location-filter" name="location_id" class="min-h-12 min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 text-sm">
                    <option value="">Tous les lieux</option>
                    {% for location in locations %}<option value="{{ location.id }}" {% if current_location_id == location.id %}selected{% endif %}>{{ location.name }}</option>{% endfor %}
                </select>
                <button type="submit" class="min-h-12 rounded-lg bg-emerald-800 px-5 py-3 text-sm font-bold text-white hover:bg-emerald-900">Afficher les articles</button>
            </form>
            {% if current_location_id %}
            <div class="mt-4 space-y-2">
                {% for item in articles %}
                <a href="{{ url_for('stock_exit', method='location', location_id=current_location_id, article_id=item.id) }}#stock-exit" class="flex min-h-14 items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3 hover:border-emerald-700 hover:bg-emerald-50">
                    {% if item.image_filename %}<img src="{{ url_for('uploaded_file', filename=item.image_filename, variant='thumb') }}" alt="Photo de {{ item.name }}" loading="lazy" decoding="async" class="h-16 w-16 shrink-0 rounded-lg border border-slate-200 bg-white object-contain" onerror="this.remove()">{% else %}<span class="flex h-16 w-16 shrink-0 items-center justify-center rounded-lg border border-slate-200 bg-white text-2xl text-slate-300" aria-hidden="true">📦</span>{% endif %}
                    <span class="flex-1"><span class="block text-sm font-bold text-slate-900">{{ item.name }}</span><span class="text-xs text-slate-600">Réf. : {{ item.reference or '—' }} · Stock : {{ item.quantity }}</span></span>
                    <span class="shrink-0 rounded-lg bg-amber-600 px-3 py-2 text-xs font-bold text-white">Choisir</span>
                </a>
                {% else %}<p class="rounded-lg bg-slate-50 p-4 text-sm text-slate-600">Aucun article dans ce lieu.</p>{% endfor %}
            </div>
            {% endif %}
        </section>
        {% endif %}

        {% if exit_method == 'equipment' %}
        <section id="exit-equipment" class="scroll-mt-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5">
            <div class="flex items-start gap-3">
                <span class="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-amber-100 text-xl" aria-hidden="true">⚙</span>
                <div><h2 class="text-base font-bold text-slate-900">4. Rechercher par équipement</h2><p class="mt-1 text-sm text-slate-600">Choisissez une machine ou un équipement pour afficher ses articles.</p></div>
            </div>
            <form method="GET" action="{{ url_for('stock_exit') }}" class="mt-3 flex flex-col gap-2 sm:flex-row">
                <input type="hidden" name="method" value="equipment">
                <label for="exit-equipment-filter" class="sr-only">Équipement</label>
                <select id="exit-equipment-filter" name="equipment_id" class="min-h-12 min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 text-sm">
                    <option value="">Tous les équipements</option>
                    {% for item in equipment %}<option value="{{ item.id }}" {% if current_equipment_id == item.id %}selected{% endif %}>{{ item.name }}</option>{% endfor %}
                </select>
                <button type="submit" class="min-h-12 rounded-lg bg-emerald-800 px-5 py-3 text-sm font-bold text-white hover:bg-emerald-900">Afficher les articles</button>
            </form>
            {% if current_equipment_id %}
            <div class="mt-4 space-y-2">
                {% for item in articles %}
                <a href="{{ url_for('stock_exit', method='equipment', equipment_id=current_equipment_id, article_id=item.id) }}#stock-exit" class="flex min-h-14 items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3 hover:border-emerald-700 hover:bg-emerald-50">
                    {% if item.image_filename %}<img src="{{ url_for('uploaded_file', filename=item.image_filename, variant='thumb') }}" alt="Photo de {{ item.name }}" loading="lazy" decoding="async" class="h-16 w-16 shrink-0 rounded-lg border border-slate-200 bg-white object-contain" onerror="this.remove()">{% else %}<span class="flex h-16 w-16 shrink-0 items-center justify-center rounded-lg border border-slate-200 bg-white text-2xl text-slate-300" aria-hidden="true">📦</span>{% endif %}
                    <span class="flex-1"><span class="block text-sm font-bold text-slate-900">{{ item.name }}</span><span class="text-xs text-slate-600">Réf. : {{ item.reference or '—' }} · Stock : {{ item.quantity }}</span></span>
                    <span class="shrink-0 rounded-lg bg-amber-600 px-3 py-2 text-xs font-bold text-white">Choisir</span>
                </a>
                {% else %}<p class="rounded-lg bg-slate-50 p-4 text-sm text-slate-600">Aucun article associé à cet équipement.</p>{% endfor %}
            </div>
            {% endif %}
        </section>
        {% endif %}

        {% if preselected_article_id and not preselected_article_found %}
        <p class="rounded-lg bg-rose-50 p-3 text-sm text-rose-800" role="alert">Cet article n’existe plus dans l’inventaire de ce site. Vérifiez le QR code ou recherchez un autre article.</p>
        {% endif %}

        {% if preselected_article_found %}
        <section id="stock-exit" class="scroll-mt-4 overflow-hidden rounded-xl border border-amber-200 bg-white shadow-sm">
            <div class="flex items-start gap-4 border-b border-amber-100 bg-amber-50 p-4 sm:p-6">
                <span class="flex h-11 w-11 shrink-0 items-center justify-center rounded-full bg-amber-500 text-2xl font-bold text-amber-950" aria-hidden="true">−</span>
                <div>
                    <h2 class="text-lg font-extrabold text-amber-950 sm:text-xl">Confirmer la sortie</h2>
                    <p class="mt-1 text-sm text-amber-900">Sélectionnez l’article, puis renseignez la quantité prélevée et le motif.</p>
                </div>
            </div>
            <div class="p-4 sm:p-6">
                <div class="space-y-4">

                    <form action="/movement_exit" method="POST" class="space-y-4">
                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                        <div>
                            <p class="mb-2 text-xs text-slate-600">{{ articles|length }} article(s) proposé(s) selon les critères de recherche.</p>
                            <label class="block text-xs font-semibold text-slate-600 mb-1">Article à prélever *</label>
                            <select id="exit-article-id" name="article_id" required class="w-full text-xs p-2.5 border border-slate-300 rounded bg-white">
                                <option value="">-- Choisir un article dans les résultats ci-dessus --</option>
                                {% for item in articles %}
                                <option value="{{ item.id }}" {% if preselected_article_id == item.id %}selected{% endif %}>{{ item.name }} (Réf: {{ item.reference or 'N/C' }}) | Stock : {{ item.quantity }}</option>
                                {% else %}
                                <option value="" disabled>Aucun article ne correspond aux critères</option>
                                {% endfor %}
                            </select>
                        </div>

                        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Quantité sortie *</label>
                                <input id="exit-quantity" type="number" name="qty" value="1" min="1" required class="w-full text-xs p-2.5 border border-slate-300 rounded font-bold">
                            </div>
                            <div>
                                <label class="block text-xs font-semibold text-slate-600 mb-1">Motif / Intervenant *</label>
                                <input type="text" name="reason" required placeholder="ex: Dépannage pompe" class="w-full text-xs p-2.5 border border-slate-300 rounded">
                            </div>
                        </div>

                        <button type="submit" class="w-full min-h-12 rounded-lg bg-amber-600 py-3 text-sm font-bold text-white shadow-sm transition hover:bg-amber-700">
                            Enregistrer la Sortie de Stock
                        </button>
                    </form>
                </div>
            </div>
        </section>
        {% endif %}
        {% endif %}
    </div>
    {% if operation_page == 'entry' %}
    <script>
        (() => {
            const input = document.getElementById("article-photo");
            const preview = document.getElementById("article-photo-preview");
            const image = document.getElementById("article-photo-image");
            const filename = document.getElementById("article-photo-name");
            if (!input) return;
            let previewUrl = null;
            input.addEventListener("change", () => {
                if (previewUrl) URL.revokeObjectURL(previewUrl);
                const file = input.files && input.files[0];
                if (!file) {
                    preview.classList.add("hidden");
                    preview.classList.remove("flex");
                    image.removeAttribute("src");
                    filename.textContent = "";
                    return;
                }
                previewUrl = URL.createObjectURL(file);
                image.src = previewUrl;
                filename.textContent = file.name;
                preview.classList.remove("hidden");
                preview.classList.add("flex");
            });
        })();

        {% if start_entry_mode %}
        window.addEventListener("load", () => {
            document.getElementById("existing-entry").scrollIntoView({
                behavior: "smooth",
                block: "start"
            });
            document.querySelector('#existing-entry input[name="qty"]').focus({ preventScroll: true });
        });
        {% endif %}
    </script>
    {% elif operation_page == 'exit' and exit_method == 'qr' %}
    <script src="https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.js"></script>
    <script>

        (() => {
            const startButton = document.getElementById("start-qr-scanner");
            const reader = document.getElementById("qr-reader");
            const video = document.getElementById("qr-video");
            const status = document.getElementById("qr-scan-status");
            const activeSiteId = "{{ g.current_site.id }}";
            const exitUrl = "{{ url_for('stock_exit', method='qr') }}";
            const canvas = document.createElement("canvas");
            const context = canvas.getContext("2d", { willReadFrequently: true });
            let mediaStream = null;
            let animationFrame = null;
            let scanning = false;
            let lastInvalidText = "";

            const stopScanner = () => {
                scanning = false;
                if (animationFrame !== null) {
                    window.cancelAnimationFrame(animationFrame);
                    animationFrame = null;
                }
                if (mediaStream) {
                    mediaStream.getTracks().forEach((track) => track.stop());
                    mediaStream = null;
                }
                video.pause();
                video.srcObject = null;
                reader.classList.add("hidden");
            };

            const scanFrame = () => {
                if (!scanning) return;
                if (video.readyState === HTMLMediaElement.HAVE_ENOUGH_DATA) {
                    canvas.width = video.videoWidth;
                    canvas.height = video.videoHeight;
                    context.drawImage(video, 0, 0, canvas.width, canvas.height);
                    const imageData = context.getImageData(0, 0, canvas.width, canvas.height);
                    const result = window.jsQR(
                        imageData.data,
                        imageData.width,
                        imageData.height,
                        { inversionAttempts: "dontInvert" }
                    );
                    if (result) {
                        let articleId = null;
                        const legacyMatch = result.data.match(/^STOCK:(\\d+)$/i);
                        if (legacyMatch) {
                            articleId = legacyMatch[1];
                        } else {
                            try {
                                const scannedUrl = new URL(result.data);
                                const scannedId = scannedUrl.searchParams.get("article_id") || "";
                                const scannedSiteId = scannedUrl.searchParams.get("site_id") || "";
                                if (
                                    scannedUrl.origin === window.location.origin
                                    && scannedUrl.pathname === "/entry"
                                    && ["choose", "entry", "exit"].includes(
                                        scannedUrl.searchParams.get("mode")
                                    )
                                    && /^\\d+$/.test(scannedId)
                                ) {
                                    if (/^\\d+$/.test(scannedSiteId) && scannedSiteId !== activeSiteId) {
                                        window.location.href = scannedUrl.href;
                                        return;
                                    }
                                    articleId = scannedId;
                                }
                            } catch {
                                articleId = null;
                            }
                        }
                        if (!articleId) {
                            if (lastInvalidText !== result.data) {
                                status.textContent = "Ce QR code ne correspond pas à un article de cette application.";
                                lastInvalidText = result.data;
                            }
                        } else {
                            stopScanner();
                            const selectedUrl = new URL(exitUrl, window.location.origin);
                            selectedUrl.searchParams.set("article_id", articleId);
                            window.location.href = selectedUrl.href + "#stock-exit";
                            return;
                        }
                    }
                }
                animationFrame = window.requestAnimationFrame(scanFrame);
            };

            startButton.addEventListener("click", async () => {
                if (scanning) {
                    stopScanner();
                    startButton.textContent = "📷 Reprendre le scan";
                    status.textContent = "Scanner arrêté.";
                    return;
                }
                if (!window.jsQR) {
                    status.textContent = "Le module de lecture QR n’a pas pu être chargé. Vérifiez votre connexion Internet ou choisissez l’article dans la liste.";
                    return;
                }
                if (!window.isSecureContext) {
                    status.textContent = "La caméra nécessite une connexion HTTPS. Ouvrez l’application avec son adresse sécurisée.";
                    return;
                }
                if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
                    status.textContent = "Ce navigateur ne permet pas l’accès à la caméra. Choisissez l’article dans la liste.";
                    return;
                }

                reader.classList.remove("hidden");
                status.textContent = "Initialisation de la caméra…";
                try {
                    mediaStream = await navigator.mediaDevices.getUserMedia({
                        audio: false,
                        video: { facingMode: { ideal: "environment" } }
                    });
                    video.srcObject = mediaStream;
                    await video.play();
                    scanning = true;
                    lastInvalidText = "";
                    startButton.textContent = "Arrêter le scan";
                    status.textContent = "Pointez la caméra vers le QR code de l’article.";
                    animationFrame = window.requestAnimationFrame(scanFrame);
                } catch (error) {
                    stopScanner();
                    status.textContent = "Accès à la caméra impossible. Vérifiez les autorisations de Safari ou choisissez l’article dans la liste. Détail : " + String(error);
                }
            });
            window.addEventListener("pagehide", stopScanner);
        })();
    </script>
    {% endif %}
"""
    + LAYOUT_FOOTER
)

# --- 2. PAGE DE SUIVI DES DONNÉES ET INVENTAIRE PAR LIEU (Corrigé avec group['items']) ---
STOCK_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <div class="space-y-6">
        {% for category, message in get_flashed_messages(with_categories=true) %}
        <p role="status" class="rounded p-3 text-sm {% if category == 'error' %}bg-rose-50 text-rose-800{% else %}bg-emerald-50 text-emerald-800{% endif %}">{{ message }}</p>
        {% endfor %}
        <div class="bg-forest text-white rounded-lg p-4 sm:p-5 shadow-sm flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border border-emerald-900">
            <div>
                <span class="text-[11px] font-semibold uppercase tracking-wider text-emerald-200">Valeur totale de l'inventaire</span>
                <div class="text-2xl font-extrabold text-white mt-0.5">{{ "%.2f"|format(total_stock_value) }} €</div>
            </div>
            <div class="flex gap-2 no-print">
                <button onclick="window.print()" class="bg-forest-light hover:bg-emerald-900 text-xs font-semibold px-4 py-2 rounded border border-emerald-700 text-white transition">
                    🖨️ Imprimer / PDF
                </button>
                <a href="{{ url_for('stock_print_view', loc_filter=current_loc) if current_loc else url_for('stock_print_view') }}" class="bg-emerald-500 hover:bg-emerald-600 text-xs font-semibold px-4 py-2 rounded border border-emerald-400 text-white transition">
                    🏷️ Fiches par lieu (photo + QR)
                </a>
            </div>
        </div>

        <div class="bg-white p-4 rounded-lg border border-slate-200 shadow-sm no-print">
            <label class="block text-xs font-semibold text-slate-700 mb-2">Recherche rapide d’article</label>
            <form method="GET" action="/stock" class="grid grid-cols-1 md:grid-cols-6 gap-3">
                <input type="search" name="search" value="{{ search_query or '' }}" aria-label="Rechercher par mot-clé ou référence" placeholder="Nom, mot-clé ou référence…" class="md:col-span-2 text-xs p-2 border border-slate-300 rounded outline-none focus:border-emerald-700">
                <select name="loc_filter" class="text-xs p-2 border border-slate-300 rounded bg-white">
                    <option value="">Tous les emplacements</option>
                    {% for loc in locations %}
                    <option value="{{ loc.id }}" {% if current_loc == loc.id %}selected{% endif %}>{{ loc.name }}</option>
                    {% endfor %}
                </select>
                <select name="eq_filter" class="text-xs p-2 border border-slate-300 rounded bg-white">
                    <option value="">Tous les équipements</option>
                    {% for eq in equipment %}
                    <option value="{{ eq.id }}" {% if current_eq == eq.id %}selected{% endif %}>{{ eq.name }}</option>
                    {% endfor %}
                </select>
                <select name="stock_status" aria-label="Filtrer par disponibilité" class="text-xs p-2 border border-slate-300 rounded bg-white">
                    <option value="" {% if current_stock_status == '' %}selected{% endif %}>Articles suivis</option>
                    <option value="out" {% if current_stock_status == 'out' %}selected{% endif %}>En rupture (quantité zéro)</option>
                    <option value="archived" {% if current_stock_status == 'archived' %}selected{% endif %}>Articles archivés</option>
                </select>
                <div class="flex gap-2">
                    <button type="submit" class="flex-1 bg-forest text-white text-xs font-semibold py-2 rounded hover:bg-forest-light transition">Filtrer</button>
                    {% if search_query or current_loc or current_eq or current_stock_status %}
                    <a href="/stock" class="px-3 py-2 text-xs bg-slate-100 text-slate-600 rounded hover:bg-slate-200 flex items-center">Effacer</a>
                    {% endif %}
                </div>
            </form>
            {% if search_query or current_stock_status %}
            <p class="mt-3 text-xs text-slate-600" role="status" aria-live="polite">
                {{ matched_article_count }} article(s){% if search_query %} correspondant(s) à « {{ search_query }} »{% endif %}{% if current_stock_status == 'out' %} en rupture{% elif current_stock_status == 'archived' %} archivé(s){% endif %}{% if current_stock_status != 'archived' %} —
                <strong class="text-emerald-800">{{ in_stock_count }} article(s) disponible(s) en stock</strong>{% endif %}
            </p>
            {% endif %}
        </div>

        <!-- RESTRUCTURATION : INVENTAIRE GROUPÉ PAR LIEU DE STOCKAGE -->
        {% if grouped_articles %}
            {% for group in grouped_articles %}
            <div class="bg-white rounded-lg border border-slate-200 shadow-sm overflow-hidden mb-6">
                <!-- En-tête du Lieu -->
                <div class="bg-forest text-white px-4 py-3 flex flex-col sm:flex-row sm:justify-between sm:items-center gap-2 border-b border-emerald-900">
                    <div class="flex flex-wrap items-center gap-2">
                        <span class="text-base text-emerald-300">📍</span>
                        <h2 class="text-sm font-bold tracking-wide uppercase">{{ group.location_name }}</h2>
                        <span class="text-[11px] bg-forest-light text-emerald-200 px-2 py-0.5 rounded-full font-semibold border border-emerald-800">
                            {{ group['items'] | length }} article(s)
                        </span>
                    </div>
                    <div class="text-xs font-semibold text-emerald-300">
                        Valeur Lieu : {{ "%.2f"|format(group.total_value) }} €
                    </div>
                </div>

                <div class="overflow-x-auto">
                    <table class="w-full text-left border-collapse text-xs print-table">
                        <thead>
                            <tr class="bg-emerald-50/60 text-slate-700 border-b border-slate-200 uppercase font-semibold text-[10px] tracking-wider">
                                <th class="p-2.5 border-r border-slate-200 text-center">Photo</th>
                                <th class="p-2.5 border-r border-slate-200">Statut</th>
                                <th class="p-2.5 border-r border-slate-200">N° Article</th>
                                <th class="p-2.5 border-r border-slate-200">Désignation</th>
                                <th class="p-2.5 border-r border-slate-200">Fournisseur / Facture</th>
                                <th class="p-2.5 border-r border-slate-200">Équipement</th>
                                <th class="p-2.5 border-r border-slate-200 text-right">Prix Unit.</th>
                                <th class="p-2.5 border-r border-slate-200 text-center">Stock Mini</th>
                                <th class="p-2.5 border-r border-slate-200 text-center">Quantité</th>
                                <th class="p-2.5 text-right border-r border-slate-200">Valeur Totale</th>
                                <th class="p-2.5 text-center no-print">Actions</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-slate-200">
                            {% for item in group['items'] %}
                            <tr class="{% if item.archived_at %}bg-slate-100{% elif item.quantity < item.min_threshold %}bg-rose-50/80 hover:bg-rose-100/80{% else %}hover:bg-slate-50/60{% endif %} transition">
                                <td class="p-2 border-r border-slate-200">
                                    {% if item.image_filename %}
                                    <img
                                        src="{{ url_for('uploaded_file', filename=item.image_filename, variant='thumb') }}"
                                        alt="Photo de {{ item.name }}"
                                        loading="lazy"
                                        decoding="async"
                                        width="56"
                                        height="56"
                                        class="w-14 h-14 rounded object-cover bg-slate-100 mx-auto"
                                    >
                                    {% else %}
                                    <span class="w-14 h-14 rounded bg-slate-100 text-slate-400 flex items-center justify-center mx-auto text-lg" aria-label="Aucune photo">📦</span>
                                    {% endif %}
                                </td>
                                <td class="p-2.5 font-bold border-r border-slate-200">
                                    {% if item.archived_at %}
                                    <span class="px-2 py-0.5 rounded text-[9px] bg-slate-300 text-slate-800 font-bold uppercase">ARCHIVÉ</span>
                                    {% elif item.quantity == 0 %}
                                    <span class="px-2 py-0.5 rounded text-[9px] bg-slate-200 text-slate-800 font-bold uppercase">RUPTURE</span>
                                    {% elif item.quantity < item.min_threshold %}
                                    <span class="px-2 py-0.5 rounded text-[9px] bg-rose-200 text-rose-900 font-bold uppercase">RECOMMANDER</span>
                                    {% else %}
                                    <span class="px-2 py-0.5 rounded text-[9px] bg-emerald-100 text-emerald-900 font-semibold uppercase">OK</span>
                                    {% endif %}
                                </td>
                                <td class="p-2.5 font-mono text-slate-500 border-r border-slate-200">{{ item.reference or '-' }}</td>
                                <td class="p-2.5 font-semibold text-slate-900 border-r border-slate-200">
                                    {{ item.name }}
                                    {% if item.is_estimated_price %}
                                    <span class="text-[9px] text-amber-700 bg-amber-50 px-1 rounded ml-1 font-normal">(Est.)</span>
                                    {% endif %}
                                </td>
                                <td class="p-2.5 text-slate-600 border-r border-slate-200">
                                    <div class="font-medium text-slate-900">{{ item.supplier or '-' }}</div>
                                    <div class="text-[9px] text-slate-400">Fac: {{ item.invoice_number or '-' }} (Entrée: {{ item.entry_date or '-' }})</div>
                                </td>
                                <td class="p-2.5 text-slate-600 border-r border-slate-200">{{ item.eq_name or '-' }}</td>
                                <td class="p-2.5 text-right text-slate-700 border-r border-slate-200 font-mono">{{ "%.2f"|format(item.price) }} €</td>
                                <td class="p-2.5 text-center font-bold text-slate-600 border-r border-slate-200 bg-slate-50/50">{{ item.min_threshold }}</td>
                                <td class="p-2.5 text-center font-extrabold text-slate-900 border-r border-slate-200">{{ item.quantity }}</td>
                                <td class="p-2.5 text-right font-bold text-slate-900 font-mono border-r border-slate-200">{{ "%.2f"|format(item.quantity * item.price) }} €</td>
                                <td class="p-2.5 text-center no-print">
                                    <div class="flex items-center justify-center gap-1.5">
                                        {% if item.archived_at %}
                                        <form action="{{ url_for('reactivate_article', id=item.id) }}" method="POST" class="inline">
                                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                            <button type="submit" class="text-emerald-800 hover:underline font-semibold text-xs">Réactiver</button>
                                        </form>
                                        {% else %}
                                        <a href="/edit/{{ item.id }}" class="text-emerald-800 hover:underline font-semibold text-xs">✏️ Modif</a>
                                        <form action="/update/{{ item.id }}" method="POST" class="inline">
                                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                            <input type="hidden" name="action" value="minus">
                                            <button type="submit" class="w-5 h-5 bg-slate-200 hover:bg-slate-300 rounded font-bold text-slate-700 text-xs">-</button>
                                        </form>
                                        <form action="/update/{{ item.id }}" method="POST" class="inline">
                                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                            <input type="hidden" name="action" value="plus">
                                            <button type="submit" class="w-5 h-5 bg-slate-200 hover:bg-slate-300 rounded font-bold text-slate-700 text-xs">+</button>
                                        </form>
                                        {% if item.quantity == 0 %}
                                        <form action="{{ url_for('archive_article', id=item.id) }}" method="POST" onsubmit="return confirm('Archiver cet article ? Il ne figurera plus dans le stock courant et ne sera pas recommandé. Son historique sera conservé.');" class="inline">
                                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                            <button type="submit" class="text-slate-700 hover:underline text-xs">Ne plus suivre</button>
                                        </form>
                                        {% endif %}
                                        {% endif %}
                                        <form action="/delete/{{ item.id }}" method="POST" onsubmit="return confirm('Supprimer cet article ?');" class="inline ml-1">
                                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                            <button type="submit" class="text-rose-600 hover:underline text-xs">Suppr</button>
                                        </form>
                                    </div>
                                </td>
                            </tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
            {% endfor %}
        {% else %}
            <div class="bg-white rounded-lg border border-slate-200 p-8 text-center text-slate-400 text-xs shadow-sm">
                Aucun article ne correspond à votre recherche ou l'inventaire est vide.
            </div>
        {% endif %}
    </div>
    {% if show_rupture_popup %}
    <div id="rupture-popup" class="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4" role="dialog" aria-modal="true" aria-labelledby="rupture-popup-title">
        <section class="w-full max-w-lg rounded-xl bg-white shadow-2xl">
            <div class="flex items-start justify-between gap-4 border-b border-rose-100 bg-rose-50 p-5">
                <div>
                    <h2 id="rupture-popup-title" class="text-lg font-bold text-rose-900">⚠️ Articles en rupture</h2>
                    <p class="mt-1 text-sm text-rose-800">{{ rupture_count }} article(s) avec un stock à zéro.</p>
                </div>
                <button type="button" id="close-rupture-popup" aria-label="Fermer l'alerte" class="min-h-11 rounded px-3 text-xl text-slate-600 hover:bg-white">×</button>
            </div>
            <div class="max-h-[55vh] overflow-y-auto p-5">
                <ul class="divide-y divide-slate-100">
                    {% for item in rupture_articles %}
                    <li class="py-2 text-sm">
                        <span class="font-semibold text-slate-900">{{ item.name }}</span>
                        <span class="block text-xs text-slate-500">Réf. : {{ item.reference or 'Non renseignée' }} · {{ item.loc_name }}</span>
                    </li>
                    {% endfor %}
                </ul>
                {% if rupture_count > rupture_articles|length %}
                <p class="mt-3 text-xs text-slate-500">Et {{ rupture_count - rupture_articles|length }} autre(s) article(s).</p>
                {% endif %}
            </div>
            <div class="flex flex-col-reverse gap-2 border-t border-slate-100 p-5 sm:flex-row sm:justify-end">
                <button type="button" id="dismiss-rupture-popup" class="min-h-11 rounded border border-slate-300 px-4 py-2 text-sm font-semibold text-slate-700">Fermer</button>
                <a href="{{ url_for('stock_view', stock_status='out') }}" class="min-h-11 rounded bg-rose-800 px-4 py-3 text-center text-sm font-semibold text-white hover:bg-rose-900">Afficher les articles en rupture</a>
            </div>
        </section>
    </div>
    <script>
        (() => {
            const popup = document.getElementById("rupture-popup");
            const closeButtons = [
                document.getElementById("close-rupture-popup"),
                document.getElementById("dismiss-rupture-popup")
            ];
            const closePopup = () => {
                popup.remove();
            };
            closeButtons.forEach((button) => button.addEventListener("click", closePopup));
            popup.addEventListener("click", (event) => {
                if (event.target === popup) closePopup();
            });
            document.addEventListener("keydown", (event) => {
                if (event.key === "Escape" && document.getElementById("rupture-popup")) closePopup();
            });
            closeButtons[0].focus();
        })();
    </script>
    {% endif %}
"""
    + LAYOUT_FOOTER
)

# --- PRINTABLE STOCK LIST BY LOCATION ---
PRINT_STOCK_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <style>
        .location-print-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 5mm; }
        .location-print-card { display: grid; grid-template-columns: 31mm 31mm minmax(0, 1fr); align-items: center; gap: 3mm; min-height: 43mm; padding: 3mm; border: 0.3mm solid #CBD5E1; border-radius: 2mm; break-inside: avoid; page-break-inside: avoid; }
        .location-print-photo, .location-print-qr { width: 30mm; height: 30mm; object-fit: contain; }
        .location-print-photo { object-fit: cover; }
        .location-print-placeholder { display: flex; width: 30mm; height: 30mm; align-items: center; justify-content: center; border: 0.3mm solid #E2E8F0; background: #F8FAFC; font-size: 8pt; color: #64748B; text-align: center; }
        .location-print-details { min-width: 0; overflow-wrap: anywhere; }
        .location-print-group { margin-bottom: 6mm; }
        @media print {
            @page { size: A4 landscape; margin: 9mm; }
            .location-print-group { break-inside: auto; }
            .location-print-group + .location-print-group { break-before: page; page-break-before: always; }
            .location-print-heading { break-after: avoid; page-break-after: avoid; }
            .location-print-card { box-shadow: none !important; background: white !important; }
            .location-print-qr, .location-print-photo { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
            .location-print-grid { gap: 3mm; }
        }
        @media screen and (max-width: 800px) {
            .location-print-grid { grid-template-columns: 1fr; }
        }
    </style>
    <div class="mx-auto max-w-7xl space-y-5">
        <section class="no-print rounded-xl bg-forest p-5 text-white shadow-sm sm:p-6">
            <p class="text-xs font-semibold uppercase tracking-wider text-emerald-200">Support terrain · Inventaire</p>
            <h1 class="mt-1 text-2xl font-extrabold">Fiches articles par lieu de stockage</h1>
            <p class="mt-2 text-sm text-emerald-100">Chaque fiche présente la photo, le QR code, la désignation et le stock minimum. Scannez le QR code pour choisir une entrée ou une sortie.</p>
            <div class="mt-4 flex flex-wrap items-end gap-3">
                <form method="GET" action="{{ url_for('stock_print_view') }}" class="flex flex-wrap items-end gap-2">
                    <label class="text-xs font-semibold text-emerald-100">Lieu
                        <select name="loc_filter" class="mt-1 min-h-11 rounded border border-slate-300 bg-white px-3 text-sm text-slate-900">
                            <option value="">Tous les lieux</option>
                            {% for location in locations %}
                            <option value="{{ location.id }}" {% if current_location_id == location.id %}selected{% endif %}>{{ location.name }}</option>
                            {% endfor %}
                        </select>
                    </label>
                    <button type="submit" class="min-h-11 rounded bg-emerald-500 px-4 py-2 text-sm font-bold text-white hover:bg-emerald-600">Filtrer</button>
                </form>
                <button type="button" onclick="window.print()" class="min-h-11 rounded border border-white/40 px-4 py-2 text-sm font-bold text-white hover:bg-white/10">Imprimer / PDF</button>
                <a href="{{ url_for('stock_view') }}" class="min-h-11 rounded border border-white/40 px-4 py-2 text-sm font-semibold text-white hover:bg-white/10">Retour au stock</a>
            </div>
            <p class="mt-3 text-xs text-emerald-200">{{ article_count }} article(s) · {{ grouped_articles|length }} lieu(x) · les articles sans emplacement sont regroupés sous « Non assigné ».</p>
        </section>

        {% for group in grouped_articles %}
        <section class="location-print-group">
            <header class="location-print-heading mb-3 flex items-end justify-between border-b-2 border-emerald-800 pb-2">
                <div>
                    <p class="text-[10px] font-bold uppercase tracking-widest text-emerald-800">Lieu de stockage</p>
                    <h2 class="text-xl font-extrabold text-slate-900">{{ group.location_name }}</h2>
                </div>
                <span class="text-xs font-semibold text-slate-600">{{ group['items']|length }} article(s)</span>
            </header>
            <div class="location-print-grid">
                {% for item in group['items'] %}
                <article class="location-print-card bg-white shadow-sm">
                    {% if item.image_filename %}
                    <img class="location-print-photo rounded border border-slate-200" src="{{ url_for('uploaded_file', filename=item.image_filename, variant='thumb') }}" alt="Photo de {{ item.name }}" decoding="async" width="360" height="360">
                    {% else %}
                    <div class="location-print-placeholder rounded">Photo non disponible</div>
                    {% endif %}
                    <img class="location-print-qr" src="{{ item.qr_code_data }}" alt="QR code pour entrée ou sortie de {{ item.name }}">
                    <div class="location-print-details">
                        <h3 class="text-sm font-extrabold leading-tight text-slate-900">{{ item.name }}</h3>
                        <p class="mt-1 text-[10px] text-slate-600">Réf. : {{ item.reference or '—' }} · ID {{ item.id }}</p>
                        <p class="mt-1 text-xs font-bold text-slate-700">Stock mini : {{ item.min_threshold }}</p>
                        {% if item.equipment_name %}<p class="mt-1 text-[10px] text-slate-600">Équipement : {{ item.equipment_name }}</p>{% endif %}
                        <p class="mt-2 text-[9px] font-semibold text-slate-500">Scanner → choisir Entrée ou Sortie</p>
                    </div>
                </article>
                {% else %}
                <p class="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-500">Aucun article dans ce lieu.</p>
                {% endfor %}
            </div>
        </section>
        {% else %}
        <p class="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-500">Aucun article à imprimer.</p>
        {% endfor %}
    </div>
"""
    + LAYOUT_FOOTER
)

# --- MOVEMENT REPORT TEMPLATE ---
MOVEMENTS_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <div class="mx-auto max-w-6xl space-y-6">
        <section class="rounded-xl bg-forest p-5 text-white shadow-sm sm:p-6">
            <p class="text-xs font-semibold uppercase tracking-wider text-emerald-200">Historique des opérations</p>
            <h1 class="mt-1 text-2xl font-extrabold">Suivi des mouvements de stock</h1>
            <p class="mt-2 text-sm text-emerald-100">Filtrez les entrées et sorties par période et par article. Les montants utilisent le prix unitaire enregistré au moment du mouvement.</p>
        </section>

        <section class="rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5 no-print">
            <form method="GET" action="{{ url_for('movement_report') }}" class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5 lg:items-end">
                <label class="text-sm font-semibold text-slate-700">Du
                    <input type="date" name="date_from" value="{{ date_from }}" required class="mt-1 w-full rounded border border-slate-300 p-2">
                </label>
                <label class="text-sm font-semibold text-slate-700">Au
                    <input type="date" name="date_to" value="{{ date_to }}" required class="mt-1 w-full rounded border border-slate-300 p-2">
                </label>
                <label class="text-sm font-semibold text-slate-700">Article
                    <select name="article_id" class="mt-1 w-full rounded border border-slate-300 bg-white p-2">
                        <option value="">Tous les articles</option>
                        {% for item in articles %}
                        <option value="{{ item.id }}" {% if current_article_id == item.id %}selected{% endif %}>{{ item.name }}{% if item.reference %} — {{ item.reference }}{% endif %}</option>
                        {% endfor %}
                    </select>
                </label>
                <div class="flex gap-2 lg:col-span-2">
                    <button type="submit" class="min-h-11 flex-1 rounded bg-forest px-4 py-2 text-sm font-bold text-white hover:bg-forest-light">Afficher</button>
                    <a href="{{ url_for('movement_report') }}" class="flex min-h-11 items-center rounded bg-slate-100 px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-200">Réinitialiser</a>
                </div>
            </form>
        </section>

        <section class="rounded-xl border border-slate-200 bg-white shadow-sm">
            <div class="flex flex-col gap-2 border-b border-slate-200 p-4 sm:flex-row sm:items-center sm:justify-between sm:p-5">
                <div>
                    <h2 class="font-bold text-slate-900">Résultats</h2>
                    <p class="text-sm text-slate-600">{{ total_movement_count }} mouvement(s) du {{ date_from }} au {{ date_to }} · page {{ current_page }} / {{ total_pages }}</p>
                </div>
                <div class="text-sm font-bold text-slate-800">Valeur totale des mouvements : {{ "%.2f"|format(total_movement_value) }} €</div>
            </div>
            {% if movements %}
            <div class="overflow-x-auto">
                <table class="w-full min-w-[850px] text-left text-sm">
                    <thead class="bg-slate-50 text-xs uppercase text-slate-600">
                        <tr>
                            <th class="p-3">Date</th>
                            <th class="p-3">Mouvement</th>
                            <th class="p-3">Article</th>
                            <th class="p-3">Personne (ID)</th>
                            <th class="p-3 text-right">Quantité</th>
                            <th class="p-3">Motif</th>
                            <th class="p-3 text-right">Prix unitaire</th>
                            <th class="p-3 text-right">Valeur</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-slate-100">
                        {% for movement in movements %}
                        <tr class="hover:bg-slate-50">
                            <td class="whitespace-nowrap p-3">{{ movement.date.strftime('%d/%m/%Y %H:%M') if movement.date else '—' }}</td>
                            <td class="p-3"><span class="rounded px-2 py-1 text-xs font-bold {% if movement.type == 'ENTREE' %}bg-emerald-100 text-emerald-900{% else %}bg-amber-100 text-amber-900{% endif %}">{{ movement.type }}</span></td>
                            <td class="p-3 font-semibold">{{ movement.article_name or 'Article supprimé' }}{% if movement.reference %}<span class="block text-xs font-normal text-slate-500">{{ movement.reference }}</span>{% endif %}</td>
                            <td class="p-3">{% if movement.actor_user_id %}<span class="font-semibold">ID {{ movement.actor_user_id }}</span>{% if movement.actor_username %}<span class="block text-xs text-slate-500">{{ movement.actor_username }}</span>{% endif %}{% else %}<span class="text-slate-500">Non renseigné</span>{% endif %}</td>
                            <td class="p-3 text-right font-semibold">{{ movement.quantity }}</td>
                            <td class="max-w-xs p-3">{{ movement.reason or '—' }}{% if movement.supplier %}<span class="block text-xs text-slate-500">Fournisseur : {{ movement.supplier }}</span>{% endif %}{% if movement.invoice_number %}<span class="block text-xs text-slate-500">Facture : {{ movement.invoice_number }}</span>{% endif %}</td>
                            <td class="whitespace-nowrap p-3 text-right">{% if movement.unit_price is not none %}{{ "%.2f"|format(movement.unit_price) }} €{% if movement.uses_current_price %}<span class="block text-xs font-normal text-slate-500">prix actuel (ancien mouvement)</span>{% endif %}{% else %}—{% endif %}</td>
                            <td class="whitespace-nowrap p-3 text-right font-semibold">{% if movement.movement_value is not none %}{{ "%.2f"|format(movement.movement_value) }} €{% else %}—{% endif %}</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
            {% else %}
            <p class="p-8 text-center text-sm text-slate-500">Aucun mouvement sur cette période pour ce filtre.</p>
            {% endif %}
            {% if total_pages > 1 %}
            <nav class="flex items-center justify-between border-t border-slate-200 p-4" aria-label="Pagination des mouvements">
                {% if has_previous_page %}
                <a href="{{ url_for('movement_report', date_from=date_from, date_to=date_to, article_id=current_article_id, page=current_page - 1) }}" class="min-h-11 rounded border border-slate-300 px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50">← Précédent</a>
                {% else %}
                <span class="min-h-11 rounded border border-slate-200 px-4 py-2 text-sm text-slate-400">← Précédent</span>
                {% endif %}
                <span class="text-sm text-slate-600">Page {{ current_page }} / {{ total_pages }}</span>
                {% if has_next_page %}
                <a href="{{ url_for('movement_report', date_from=date_from, date_to=date_to, article_id=current_article_id, page=current_page + 1) }}" class="min-h-11 rounded border border-slate-300 px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50">Suivant →</a>
                {% else %}
                <span class="min-h-11 rounded border border-slate-200 px-4 py-2 text-sm text-slate-400">Suivant →</span>
                {% endif %}
            </nav>
            {% endif %}
        </section>
    </div>
"""
    + LAYOUT_FOOTER
)

# --- MONTHLY STOCK CLOSING TEMPLATE ---
MONTHLY_CLOSE_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <style>
        .closing-table { min-width: 1140px; }
        @media print {
            @page { size: landscape; margin: 12mm; }
            .closing-table { min-width: 0 !important; font-size: 8pt !important; }
            .closing-table th, .closing-table td { padding: 4px !important; }
            .closing-table thead { display: table-header-group; }
            .closing-table tr { break-inside: avoid; }
            .closing-summary {
                display: table !important;
                width: 100%;
                table-layout: fixed;
                border-collapse: separate;
                border-spacing: 8px;
                break-inside: avoid;
                page-break-inside: avoid;
            }
            .closing-summary-card {
                display: table-cell !important;
                width: 25%;
                break-inside: avoid;
                page-break-inside: avoid;
                vertical-align: top;
            }
            .closing-section {
                overflow: visible !important;
                break-inside: auto;
                page-break-inside: auto;
            }
            .closing-section > div:first-child {
                break-after: avoid;
                page-break-after: avoid;
            }
            body { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        }
    </style>
    <div class="mx-auto max-w-7xl space-y-5">
        <section class="rounded-xl bg-forest p-5 text-white shadow-sm sm:p-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                <div>
                    <p class="text-xs font-semibold uppercase tracking-wider text-emerald-200">Contrôle de gestion · Inventaire</p>
                    <h1 class="mt-1 text-2xl font-extrabold">État mensuel des stocks</h1>
                    <p class="mt-2 text-sm text-emerald-100">Période : {{ period_label }} · du {{ period_start_label }} au {{ period_end_label }}</p>
                    {% if current_month %}<p class="mt-2 inline-flex rounded bg-amber-300 px-2 py-1 text-xs font-bold text-amber-950">Période en cours · état provisoire</p>{% endif %}
                </div>
                <div class="no-print flex flex-wrap gap-2">
                    <form method="GET" action="{{ url_for('monthly_close') }}" class="flex items-center gap-2">
                        <label for="closing-month" class="sr-only">Mois à clôturer</label>
                        <input id="closing-month" type="month" name="month" value="{{ month_key }}" max="{{ current_month_key }}" required class="min-h-11 rounded border border-white/30 bg-white px-3 text-sm text-slate-900">
                        <input type="hidden" name="status" value="{{ current_status }}">
                        <button type="submit" class="min-h-11 rounded bg-emerald-500 px-4 py-2 text-sm font-bold text-white hover:bg-emerald-600">Afficher</button>
                    </form>
                    <button type="button" onclick="window.print()" class="min-h-11 rounded border border-white/40 px-4 py-2 text-sm font-bold text-white hover:bg-white/10">Imprimer / PDF</button>
                    <a href="{{ url_for('monthly_close', month=month_key, view='locations') }}" class="min-h-11 rounded border border-white/40 px-4 py-2 text-sm font-bold text-white hover:bg-white/10">Synthèse par lieu</a>
                </div>
            </div>
            <p class="mt-4 rounded-lg border border-emerald-700 bg-emerald-950/40 p-3 text-xs leading-relaxed text-emerald-100">
                Méthode : CUMP mobile reconstitué par ordre chronologique. Le stock antérieur à l’historique est estimé
                pour rapprocher les mouvements du stock actuel. En l’absence de coût positif documenté, notamment pour
                une entrée à 0 €, le dernier prix d’achat positif antérieur à la période est utilisé, sinon le prix actuel ;
                ces montants sont signalés « Estimé ».
                Cette reconstitution indicative ne remplace pas un inventaire d’ouverture validé.
            </p>
            <p class="mt-2 text-right text-[11px] text-emerald-200">Édité le {{ generated_at }}</p>
        </section>

        {% if unverified_count or unvalued_count or legacy_price_status_count or estimated_count or orphaned_movement_count or unassigned_location_count or unassigned_equipment_count or duplicate_name_count %}
        <section class="rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950" role="alert">
            <h2 class="font-bold">Points de contrôle avant validation</h2>
            <ul class="mt-1 list-inside list-disc space-y-1">
                {% if unverified_count %}<li>{{ unverified_count }} article(s) ne peuvent pas être rapprochés de façon cohérente au stock actuel ; leurs soldes sont marqués « À vérifier ».</li>{% endif %}
                {% if unvalued_count %}<li>{{ unvalued_count }} article(s) en stock n’ont pas de coût d’entrée exploitable pour calculer leur CUMP.</li>{% endif %}
                {% if legacy_price_status_count %}<li>Le statut estimatif d’anciens prix n’est pas historisé pour {{ legacy_price_status_count }} article(s) ; ces prix et soldes d’ouverture sont donc estimés.</li>{% endif %}
                {% if estimated_count %}<li>{{ estimated_count }} article(s) ont un coût d’entrée estimatif ou un statut de prix historique incomplet.</li>{% endif %}
                {% if orphaned_movement_count %}<li>{{ orphaned_movement_count }} mouvement(s) historiques, tous sites confondus, ne sont plus rattachés à une fiche article et ne peuvent pas être ventilés.</li>{% endif %}
                {% if duplicate_name_count %}<li>{{ duplicate_name_count }} désignation(s) sont utilisées par plusieurs fiches. Chaque ligne reste séparée par identifiant (ID) ; aucune fusion automatique n’est faite, car chaque fiche a son propre historique.</li>{% endif %}
                {% if unassigned_location_count %}<li>{{ unassigned_location_count }} fiche(s) n’ont pas d’emplacement renseigné, directement ou via leur équipement.</li>{% endif %}
                {% if unassigned_equipment_count %}<li>{{ unassigned_equipment_count }} fiche(s) n’ont pas d’équipement associé. Vérifiez la configuration si cette information est requise.</li>{% endif %}
            </ul>
            {% if unassigned_location_count or unassigned_equipment_count %}<a href="{{ url_for('settings_view') }}" class="mt-2 inline-block font-semibold text-amber-900 underline no-print">Vérifier les emplacements et équipements dans Réglages</a>{% endif %}
        </section>
        {% endif %}

        <section class="closing-summary grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <div class="closing-summary-card rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
                <p class="text-xs font-semibold uppercase text-slate-500">Stock d’ouverture · CUMP</p>
                <p class="mt-1 text-xl font-extrabold text-slate-900">{{ "%.2f"|format(opening_value) }} €</p>
                {% if opening_unvalued_count or unverified_count or orphaned_movement_count %}<p class="mt-1 text-xs text-amber-800">Partiel · {{ opening_unvalued_count }} non valorisé(s), {{ unverified_count }} à vérifier</p>{% endif %}
            </div>
            <div class="closing-summary-card rounded-lg border border-emerald-200 bg-white p-4 shadow-sm">
                <p class="text-xs font-semibold uppercase text-slate-500">Entrées du mois</p>
                <p class="mt-1 text-xl font-extrabold text-emerald-900">{{ "%.2f"|format(entries_value) }} €</p>
                <p class="mt-1 text-xs text-slate-600">{{ entries_quantity }} unité(s){% if entries_unvalued_count or unverified_count or orphaned_movement_count %} · total partiel{% endif %}</p>
            </div>
            <div class="closing-summary-card rounded-lg border border-amber-200 bg-white p-4 shadow-sm">
                <p class="text-xs font-semibold uppercase text-slate-500">Sorties du mois · CUMP</p>
                <p class="mt-1 text-xl font-extrabold text-amber-900">{{ "%.2f"|format(exits_value) }} €</p>
                <p class="mt-1 text-xs text-slate-600">{{ exits_quantity }} unité(s){% if exits_unvalued_count or unverified_count or orphaned_movement_count %} · total partiel{% endif %}</p>
            </div>
            <div class="closing-summary-card rounded-lg border border-forest bg-white p-4 shadow-sm">
                <p class="text-xs font-semibold uppercase text-slate-500">Stock de clôture · CUMP</p>
                <p class="mt-1 text-xl font-extrabold text-forest">{{ "%.2f"|format(closing_value) }} €</p>
                <p class="mt-1 text-xs text-slate-600">{{ closing_quantity }} unité(s){% if unvalued_count or unverified_count or orphaned_movement_count %} · total partiel{% endif %}</p>
            </div>
        </section>

        <section class="closing-section overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div class="flex flex-col gap-1 border-b border-slate-200 p-4 sm:flex-row sm:items-end sm:justify-between">
                <div>
                    <h2 class="font-bold text-slate-900">Détail par article</h2>
                    <p class="text-xs text-slate-600">{{ filtered_monthly_close_rows|length }} article(s) affiché(s) sur {{ monthly_close_rows|length }} · Soldes issus du journal jusqu’à la fin de période</p>
                </div>
                <div class="no-print flex flex-wrap items-end gap-2">
                    <form method="GET" action="{{ url_for('monthly_close') }}" class="flex flex-wrap items-end gap-2">
                        <input type="hidden" name="month" value="{{ month_key }}">
                        <label for="monthly-close-status" class="text-xs font-semibold text-slate-600">Statut
                            <select id="monthly-close-status" name="status" class="mt-1 min-h-11 rounded border border-slate-300 bg-white px-3 text-sm text-slate-900">
                                <option value="" {% if current_status == '' %}selected{% endif %}>Tous les statuts</option>
                                <option value="OK" {% if current_status == 'OK' %}selected{% endif %}>OK</option>
                                <option value="Estimé" {% if current_status == 'Estimé' %}selected{% endif %}>Estimé</option>
                                <option value="À vérifier" {% if current_status == 'À vérifier' %}selected{% endif %}>À vérifier</option>
                                <option value="Non valorisable" {% if current_status == 'Non valorisable' %}selected{% endif %}>Non valorisable</option>
                                <option value="Prix historique à contrôler" {% if current_status == 'Prix historique à contrôler' %}selected{% endif %}>Prix historique à contrôler</option>
                            </select>
                        </label>
                        <button type="submit" class="min-h-11 rounded bg-emerald-800 px-4 py-2 text-sm font-bold text-white hover:bg-emerald-900">Filtrer</button>
                    </form>
                </div>
            </div>
            <p class="px-4 pb-3 text-xs text-slate-500">Le filtre s’applique au détail par article ; les totaux et alertes de synthèse restent calculés sur tous les statuts.</p>
            <div class="overflow-x-auto">
                <table class="closing-table w-full border-collapse text-left text-xs">
                    <thead class="bg-slate-100 text-[10px] uppercase tracking-wide text-slate-600">
                        <tr>
                            <th class="p-2">Statut</th>
                            <th class="p-2">Référence</th>
                            <th class="p-2">Article</th>
                            <th class="p-2">Emplacement / équipement</th>
                            <th class="p-2 text-right">Entrées Qté</th>
                            <th class="p-2 text-right">Entrées €</th>
                            <th class="p-2 text-right">Sorties Qté</th>
                            <th class="p-2 text-right">Sorties €</th>
                            <th class="p-2 text-right">Clôture Qté</th>
                            <th class="p-2 text-right">CUMP clôture</th>
                            <th class="p-2 text-right">Valeur clôture</th>
                            <th class="no-print p-2">Action</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-slate-100">
                        {% for item in filtered_monthly_close_rows %}
                        <tr class="{% if item.status == 'À vérifier' %}bg-rose-50{% elif item.status != 'OK' %}bg-amber-50{% else %}hover:bg-slate-50{% endif %}">
                            <td class="whitespace-nowrap p-2 font-semibold {% if item.status == 'À vérifier' %}text-rose-800{% elif item.status != 'OK' %}text-amber-800{% else %}text-emerald-800{% endif %}">{{ item.status }}</td>
                            <td class="whitespace-nowrap p-2 font-mono">{{ item.reference or '—' }}</td>
                            <td class="p-2 font-semibold text-slate-900">{{ item.name }}<span class="ml-1 whitespace-nowrap text-[10px] font-normal text-slate-500">(ID {{ item.id }})</span></td>
                            <td class="p-2">{{ item.location_name }}<span class="block text-slate-500">{{ item.equipment_name or 'Équipement non renseigné' }}</span></td>
                            <td class="p-2 text-right">{{ item.entries_quantity }}</td>
                            <td class="whitespace-nowrap p-2 text-right">{% if item.entries_value is not none %}{{ "%.2f"|format(item.entries_value) }} €{% else %}—{% endif %}</td>
                            <td class="p-2 text-right">{{ item.exits_quantity }}</td>
                            <td class="whitespace-nowrap p-2 text-right">{% if item.exits_value is not none %}{{ "%.2f"|format(item.exits_value) }} €{% else %}—{% endif %}</td>
                            <td class="p-2 text-right font-bold">{{ item.closing_quantity if item.closing_quantity is not none else 'À vérifier' }}</td>
                            <td class="whitespace-nowrap p-2 text-right">{% if item.closing_cump is not none %}{{ "%.2f"|format(item.closing_cump) }} €{% else %}—{% endif %}</td>
                            <td class="whitespace-nowrap p-2 text-right font-bold">{% if item.closing_value is not none %}{{ "%.2f"|format(item.closing_value) }} €{% else %}—{% endif %}</td>
                            <td class="no-print whitespace-nowrap p-2">
                                {% if item.can_edit %}
                                <a href="{{ url_for('edit_article', id=item.id, return_month=month_key, return_status=current_status) }}" class="font-semibold text-emerald-800 underline hover:text-emerald-950">Corriger</a>
                                {% else %}
                                <span class="text-slate-500">Archivé</span>
                                {% endif %}
                            </td>
                        </tr>
                        {% else %}
                        <tr><td colspan="12" class="p-8 text-center text-slate-500">Aucun article à présenter.</td></tr>
                        {% endfor %}
                    </tbody>
                    <tfoot class="border-t-2 border-slate-300 bg-slate-50 font-bold text-slate-900">
                        <tr>
                            <td colspan="4" class="p-2">Totaux des lignes rapprochées · valeurs disponibles · tous statuts</td>
                            <td class="p-2 text-right">{{ entries_quantity }}</td>
                            <td class="p-2 text-right">{{ "%.2f"|format(entries_value) }} €</td>
                            <td class="p-2 text-right">{{ exits_quantity }}</td>
                            <td class="p-2 text-right">{{ "%.2f"|format(exits_value) }} €</td>
                            <td class="p-2 text-right">{{ closing_quantity }}</td>
                            <td class="p-2"></td>
                            <td class="p-2 text-right">{{ "%.2f"|format(closing_value) }} €</td>
                            <td class="no-print p-2"></td>
                        </tr>
                    </tfoot>
                </table>
            </div>
        </section>
        <p class="text-[11px] leading-relaxed text-slate-500">
            Contrôle : les soldes sont reconstitués à partir des mouvements, en supposant un stock initial nul avant le premier mouvement enregistré.
            Le statut « À vérifier » signale notamment un mouvement de sortie sans solde antérieur documenté ou un écart avec le stock actuel.
            Les anciens prix estimatifs ne sont pas toujours identifiables. Les prix proviennent d’un type numérique flottant et les montants sont arrondis à deux décimales à l’affichage ; vérifiez les justificatifs et la règle de valorisation comptable avant validation.
        </p>
    </div>
"""
    + LAYOUT_FOOTER
)

# --- MONTHLY STOCK SUMMARY BY LOCATION ---
MONTHLY_LOCATION_SUMMARY_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <style>
        .location-summary-table { min-width: 420px; }
        @media print {
            @page { size: landscape; margin: 12mm; }
            .location-summary-table { min-width: 0 !important; font-size: 9pt !important; }
            .location-summary-table th, .location-summary-table td { padding: 6px !important; }
            .location-summary-table thead { display: table-header-group; }
            .location-summary-table tr { break-inside: avoid; page-break-inside: avoid; }
            .location-summary-section { overflow: visible !important; }
            body { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        }
    </style>
    <div class="mx-auto max-w-7xl space-y-5">
        <section class="rounded-xl bg-forest p-5 text-white shadow-sm sm:p-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                <div>
                    <p class="text-xs font-semibold uppercase tracking-wider text-emerald-200">Synthèse mensuelle · {{ g.current_site.name }}</p>
                    <h1 class="mt-1 text-2xl font-extrabold">Stocks par lieu de stockage</h1>
                    <p class="mt-2 text-sm text-emerald-100">Période : {{ period_label }} · du {{ period_start_label }} au {{ period_end_label }}</p>
                    {% if current_month %}<p class="mt-2 inline-flex rounded bg-amber-300 px-2 py-1 text-xs font-bold text-amber-950">Période en cours · état provisoire</p>{% endif %}
                </div>
                <div class="no-print flex flex-wrap gap-2">
                    <button type="button" onclick="window.print()" class="min-h-11 rounded border border-white/40 px-4 py-2 text-sm font-bold text-white hover:bg-white/10">Imprimer / PDF</button>
                    <a href="{{ url_for('monthly_close', month=month_key) }}" class="min-h-11 rounded border border-white/40 px-4 py-2 text-sm font-bold text-white hover:bg-white/10">Retour à l’état mensuel</a>
                </div>
            </div>
            <p class="mt-3 text-right text-[11px] text-emerald-200">Édité le {{ generated_at }}</p>
        </section>

        <section class="location-summary-section overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div class="border-b border-slate-200 p-4">
                <h2 class="font-bold text-slate-900">Synthèse par lieu</h2>
                <p class="mt-1 text-xs text-slate-600">Valeur du stock par lieu · « ≈ » indique une estimation lorsque l’historique ne permet pas de reconstituer la clôture.</p>
            </div>
            <div class="overflow-x-auto">
                <table class="location-summary-table w-full border-collapse text-left text-xs">
                    <thead class="bg-slate-100 text-[10px] uppercase tracking-wide text-slate-600">
                        <tr>
                            <th class="p-3">Lieu de stockage</th>
                            <th class="p-3 text-right">Valeur du stock</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-slate-100">
                        {% for item in location_summary_rows %}
                        <tr class="hover:bg-slate-50">
                            <td class="p-3 font-semibold text-slate-900">{{ item.location_name }}</td>
                            <td class="whitespace-nowrap p-3 text-right font-bold">{% if item.estimated %}≈ {% endif %}{{ "%.2f"|format(item.closing_value) }} €</td>
                        </tr>
                        {% else %}
                        <tr><td colspan="2" class="p-8 text-center text-slate-500">Aucun article à présenter.</td></tr>
                        {% endfor %}
                    </tbody>
                    <tfoot class="border-t-2 border-slate-300 bg-slate-50 font-bold text-slate-900">
                        <tr>
                            <td class="p-3">Valeur totale du site</td>
                            <td class="whitespace-nowrap p-3 text-right">{% if location_summary_totals_estimated %}≈ {% endif %}{{ "%.2f"|format(location_summary_totals) }} €</td>
                        </tr>
                    </tfoot>
                </table>
            </div>
        </section>
        <p class="text-xs text-slate-500">Pour les articles dont la clôture historique est incomplète, la valeur est estimée à partir de la quantité disponible et du prix actuel de la fiche.</p>
    </div>
"""
    + LAYOUT_FOOTER
)

# --- EDIT ARTICLE TEMPLATE ---
EDIT_ARTICLE_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <div class="max-w-2xl mx-auto space-y-6">
        {% for category, message in get_flashed_messages(with_categories=true) %}
        <p role="status" class="rounded-lg p-4 text-sm {% if category == 'error' %}border border-rose-200 bg-rose-50 text-rose-800{% else %}border border-emerald-200 bg-emerald-50 text-emerald-900{% endif %} no-print">{{ message }}</p>
        {% endfor %}
        {% if article_created %}
        <p class="rounded-lg border border-emerald-200 bg-emerald-50 p-4 text-sm font-semibold text-emerald-900 no-print" role="status">Article créé. Imprimez son QR code : le scanner avec l’appareil photo du téléphone ouvre directement le choix Entrée ou Sortie de stock. Une connexion sera demandée si nécessaire.</p>
        {% endif %}
        <div class="bg-white rounded-lg border border-slate-200 p-5 shadow-sm space-y-4 no-print">
            <div class="flex justify-between items-center pb-3 border-b border-slate-200">
                <h1 class="text-base font-bold text-slate-900">✏️ Modifier l'Article</h1>
                {% if return_month %}
                <a href="{{ url_for('monthly_close', month=return_month, status=return_status) }}" class="text-xs text-emerald-800 hover:underline font-semibold">← Retour à l’état mensuel</a>
                {% else %}
                <a href="/stock" class="text-xs text-emerald-800 hover:underline font-semibold">← Retour au tableau</a>
                {% endif %}
            </div>

            <form action="{{ url_for('edit_article', id=article.id, return_month=return_month, return_status=return_status) }}" method="POST" enctype="multipart/form-data" class="space-y-4">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div class="md:col-span-2">
                        <label class="block text-xs font-semibold text-slate-600 mb-1">Désignation / Nom *</label>
                        <input type="text" name="name" value="{{ article.name }}" required class="w-full text-xs p-2.5 border border-slate-300 rounded outline-none focus:border-emerald-700">
                    </div>
                    <div>
                        <label class="block text-xs font-semibold text-slate-600 mb-1">Référence</label>
                        <input type="text" name="reference" value="{{ article.reference or '' }}" class="w-full text-xs p-2.5 border border-slate-300 rounded outline-none focus:border-emerald-700">
                    </div>
                </div>

                <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
                    <div>
                        <label class="block text-xs font-semibold text-slate-600 mb-1">Quantité *</label>
                        <input type="number" name="quantity" value="{{ article.quantity }}" min="0" required class="w-full text-xs p-2.5 border border-slate-300 rounded font-bold">
                    </div>
                    <div>
                        <label class="block text-xs font-semibold text-slate-600 mb-1">Stock Mini *</label>
                        <input type="number" name="min_threshold" value="{{ article.min_threshold }}" min="0" required class="w-full text-xs p-2.5 border border-slate-300 rounded font-bold text-rose-600">
                    </div>
                    <div>
                        <label class="block text-xs font-semibold text-slate-600 mb-1">Prix Unitaire (€)</label>
                        <input type="number" step="0.01" name="price" value="{{ article.price }}" required class="w-full text-xs p-2.5 border border-slate-300 rounded">
                    </div>
                    <div class="flex items-end pb-2">
                        <label class="flex items-center gap-2 text-xs text-slate-600 cursor-pointer">
                            <input type="checkbox" name="is_estimated_price" value="1" {% if article.is_estimated_price %}checked{% endif %} class="rounded border-slate-300 text-emerald-800">
                            <span>Prix estimé</span>
                        </label>
                    </div>
                </div>

                <div class="grid grid-cols-1 md:grid-cols-3 gap-4 bg-emerald-50/40 p-3 rounded border border-emerald-100">
                    <div>
                        <label class="block text-xs font-semibold text-slate-600 mb-1">Fournisseur</label>
                        <input type="text" name="supplier" value="{{ article.supplier or '' }}" class="w-full text-xs p-2 border border-slate-300 rounded bg-white">
                    </div>
                    <div>
                        <label class="block text-xs font-semibold text-slate-600 mb-1">N° de facture</label>
                        <input type="text" name="invoice_number" value="{{ article.invoice_number or '' }}" class="w-full text-xs p-2 border border-slate-300 rounded bg-white">
                    </div>
                    <div>
                        <label class="block text-xs font-semibold text-slate-600 mb-1">Date d'entrée</label>
                        <input type="date" name="entry_date" value="{{ article.entry_date or '' }}" class="w-full text-xs p-2 border border-slate-300 rounded bg-white font-medium">
                    </div>
                </div>

                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                        <label class="block text-xs font-semibold text-slate-600 mb-1">Emplacement</label>
                        <select name="location_id" class="w-full text-xs p-2.5 border border-slate-300 rounded bg-white">
                            <option value="">-- Aucun --</option>
                            {% for loc in locations %}
                            <option value="{{ loc.id }}" {% if article.location_id == loc.id %}selected{% endif %}>{{ loc.name }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div>
                        <label class="block text-xs font-semibold text-slate-600 mb-1">Équipement</label>
                        <select name="equipment_id" class="w-full text-xs p-2.5 border border-slate-300 rounded bg-white">
                            <option value="">-- Aucun --</option>
                            {% for eq in equipment %}
                            <option value="{{ eq.id }}" {% if article.equipment_id == eq.id %}selected{% endif %}>{{ eq.name }}</option>
                            {% endfor %}
                        </select>
                    </div>
                </div>

                <div>
                    <label class="block text-xs font-semibold text-slate-600 mb-1">Remplacer la photo (Optionnel)</label>
                    <input type="file" name="photo" accept="image/*" class="w-full text-xs text-slate-500">
                </div>

                <div class="flex gap-3 pt-2">
                    <button type="submit" class="flex-1 bg-forest hover:bg-forest-light text-white font-semibold py-2.5 rounded text-xs transition">Mettre à jour l'article</button>
                    <a href="/stock" class="px-4 py-2.5 bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-semibold rounded text-center">Annuler</a>
                </div>
            </form>
        </div>
        <section class="no-print rounded-lg border border-sky-200 bg-white p-5 shadow-sm">
            <h2 class="text-sm font-bold text-slate-900">Copier ou déplacer le stock</h2>
            <p class="mt-1 text-xs leading-relaxed text-slate-600">La copie crée une nouvelle fiche sans stock. Le déplacement transfère la quantité choisie et conserve une trace d’entrée et de sortie.</p>
            <form action="{{ url_for('article_relocate', id=article.id) }}" method="POST" class="mt-4 space-y-3 border-t border-slate-100 pt-4">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input type="hidden" name="operation" value="copy">
                <p class="text-xs font-semibold text-slate-800">Copier la fiche (stock initial à 0)</p>
                <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <label class="text-xs font-semibold text-slate-600">Site de destination
                        <select name="target_site_id" data-location-target="copy-location" class="mt-1 w-full rounded border border-slate-300 bg-white p-2.5 text-sm" required>
                            {% for site in sites %}<option value="{{ site.id }}" {% if site.id == article.site_id %}selected{% endif %}>{{ site.name }}</option>{% endfor %}
                        </select>
                    </label>
                    <label class="text-xs font-semibold text-slate-600">Lieu de stockage
                        <select id="copy-location" name="target_location_id" class="mt-1 w-full rounded border border-slate-300 bg-white p-2.5 text-sm">
                            <option value="">-- Aucun --</option>
                            {% for location in destination_locations %}<option value="{{ location.id }}" data-site-id="{{ location.site_id }}">{{ location.name }}</option>{% endfor %}
                        </select>
                    </label>
                </div>
                <button type="submit" class="min-h-11 rounded-lg border border-sky-700 px-4 py-2 text-sm font-bold text-sky-800 hover:bg-sky-50">Copier la fiche</button>
            </form>
            <form action="{{ url_for('article_relocate', id=article.id) }}" method="POST" class="mt-4 space-y-3 border-t border-slate-100 pt-4">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input type="hidden" name="operation" value="transfer">
                <p class="text-xs font-semibold text-slate-800">Déplacer une quantité de stock</p>
                <div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <label class="text-xs font-semibold text-slate-600">Quantité à déplacer
                        <input type="number" name="quantity" min="1" max="{{ article.quantity }}" value="1" {% if article.quantity < 1 %}disabled{% else %}required{% endif %} class="mt-1 w-full rounded border border-slate-300 p-2.5 text-sm">
                    </label>
                    <label class="text-xs font-semibold text-slate-600">Site de destination
                        <select name="target_site_id" data-location-target="transfer-location" class="mt-1 w-full rounded border border-slate-300 bg-white p-2.5 text-sm" required>
                            {% for site in sites %}<option value="{{ site.id }}" {% if site.id == article.site_id %}selected{% endif %}>{{ site.name }}</option>{% endfor %}
                        </select>
                    </label>
                    <label class="text-xs font-semibold text-slate-600">Lieu de stockage
                        <select id="transfer-location" name="target_location_id" class="mt-1 w-full rounded border border-slate-300 bg-white p-2.5 text-sm">
                            <option value="">-- Aucun --</option>
                            {% for location in destination_locations %}<option value="{{ location.id }}" data-site-id="{{ location.site_id }}">{{ location.name }}</option>{% endfor %}
                        </select>
                    </label>
                </div>
                {% if article.quantity < 1 %}<p class="text-xs text-amber-800">Le stock est à zéro : il n’y a aucune quantité à déplacer.</p>{% endif %}
                <button type="submit" {% if article.quantity < 1 %}disabled{% endif %} class="min-h-11 rounded-lg bg-sky-800 px-4 py-2 text-sm font-bold text-white hover:bg-sky-900 disabled:cursor-not-allowed disabled:opacity-50">Déplacer le stock</button>
            </form>
        </section>
        <style>
            @page { size: 85mm 55mm; margin: 0; }
        </style>
        <section class="article-qr-card rounded-xl border border-slate-200 bg-white p-5 text-center shadow-sm">
            {% if article.image_filename %}
            <img src="{{ url_for('uploaded_file', filename=article.image_filename) }}" alt="Photo de {{ article.name }}" loading="eager" decoding="sync" class="article-qr-photo h-40 w-32 rounded object-contain bg-white" onerror="this.remove()">
            {% endif %}
            <div class="article-qr-code mx-auto mt-4 w-fit rounded-lg border border-slate-200 bg-white p-3">
                <img src="{{ qr_code_data }}" alt="QR code de l’article {{ article.name }}" class="h-56 w-56">
            </div>
            <div class="article-qr-details">
                <h2 class="text-lg font-bold text-slate-900">{{ article.name }}</h2>
                <p class="article-reference text-sm text-slate-600">Réf. : {{ article.reference or '—' }}</p>
                <p class="qr-scan-hint mt-1 text-xs text-slate-500">Scanner pour entrée ou sortie</p>
            </div>
            <div class="mt-4 flex flex-col justify-center gap-2 sm:flex-row no-print">
                <button type="button" onclick="printArticleQrLabel()" class="min-h-11 rounded-lg bg-emerald-800 px-4 py-2 text-sm font-bold text-white hover:bg-emerald-900">Imprimer l’étiquette avec photo</button>
                <a href="{{ qr_code_data }}" download="qr-article-{{ article.id }}.png" class="flex min-h-11 items-center justify-center rounded-lg border border-slate-300 px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50">Télécharger l’image</a>
            </div>
        </section>
        <script>
            document.querySelectorAll("[data-location-target]").forEach((siteSelect) => {
                const locationSelect = document.getElementById(siteSelect.dataset.locationTarget);
                const filterLocations = () => {
                    Array.from(locationSelect.options).forEach((option) => {
                        if (!option.value) return;
                        option.hidden = option.dataset.siteId !== siteSelect.value;
                    });
                    if (locationSelect.selectedOptions[0]?.hidden) locationSelect.value = "";
                };
                siteSelect.addEventListener("change", filterLocations);
                filterLocations();
            });

            async function printArticleQrLabel() {
                const photo = document.querySelector(".article-qr-photo");
                if (photo && !photo.complete) {
                    await new Promise((resolve) => {
                        photo.addEventListener("load", resolve, { once: true });
                        photo.addEventListener("error", resolve, { once: true });
                    });
                }
                if (photo && photo.naturalWidth > 0) {
                    try {
                        await photo.decode();
                    } catch (error) {
                        photo.hidden = true;
                        photo.nextElementSibling.hidden = false;
                    }
                }
                window.print();
            }
        </script>
    </div>
"""
    + LAYOUT_FOOTER
)

# --- 3. PAGE DE RÉGLAGES ---
SETTINGS_TEMPLATE = (
    LAYOUT_HEADER
    + """
    <div class="max-w-6xl mx-auto space-y-6">
        <div class="bg-white rounded-lg border border-slate-200 p-4 shadow-sm">
            <h1 class="text-base font-bold text-slate-900">{{ 'Réglages & Configuration' if section == 'home' else {'sites': 'Gestion des sites', 'locations': 'Emplacements de stockage', 'equipment': 'Équipements & machines', 'users': 'Gestion des utilisateurs', 'connections': 'Connexions & historique'}[section] }}</h1>
            <p class="text-xs text-slate-500">{% if section == 'home' %}Choisissez une rubrique à configurer.{% elif section == 'sites' %}Créez et modifiez les sites, puis classez-les par entité.{% elif section == 'locations' %}Gérez les lieux de stockage du site {{ g.current_site.name }}.{% elif section == 'equipment' %}Gérez les équipements et leurs emplacements pour le site {{ g.current_site.name }}.{% elif section == 'connections' %}Consultez les sessions actives et les dernières connexions réussies.{% else %}Gérez les comptes et leurs accès à l’application.{% endif %}</p>
        </div>
        {% for category, message in get_flashed_messages(with_categories=true) %}
        <p role="status" class="rounded p-3 text-sm {% if category == 'error' %}bg-rose-50 text-rose-800{% else %}bg-emerald-50 text-emerald-800{% endif %}">{{ message }}</p>
        {% endfor %}

        {% if section == 'home' %}
        <nav class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3" aria-label="Rubriques des réglages">
            {% if current_user.role == 'admin' %}
            <a href="{{ url_for('settings_view', section='sites') }}" class="flex min-h-40 flex-col justify-between rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200">
                <span class="text-3xl" aria-hidden="true">🏢</span><span><strong class="block text-base text-slate-900">Gestion des sites</strong><span class="mt-1 block text-sm text-slate-500">Ajouter ou modifier les sites et leur entité.</span></span>
            </a>
            {% endif %}
            <a href="{{ url_for('settings_view', section='locations') }}" class="flex min-h-40 flex-col justify-between rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200">
                <span class="text-3xl" aria-hidden="true">📍</span><span><strong class="block text-base text-slate-900">Emplacements de stockage</strong><span class="mt-1 block text-sm text-slate-500">Créer, renommer ou supprimer les lieux.</span></span>
            </a>
            <a href="{{ url_for('settings_view', section='equipment') }}" class="flex min-h-40 flex-col justify-between rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200">
                <span class="text-3xl" aria-hidden="true">⚙️</span><span><strong class="block text-base text-slate-900">Équipements & machines</strong><span class="mt-1 block text-sm text-slate-500">Consulter et modifier les équipements du site.</span></span>
            </a>
            {% if current_user.role == 'admin' %}
            <a href="{{ url_for('settings_view', section='users') }}" class="flex min-h-40 flex-col justify-between rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200">
                <span class="text-3xl" aria-hidden="true">👥</span><span><strong class="block text-base text-slate-900">Gestion des utilisateurs</strong><span class="mt-1 block text-sm text-slate-500">Inviter, modifier ou supprimer des comptes.</span></span>
            </a>
            <a href="{{ url_for('settings_view', section='connections') }}" class="flex min-h-40 flex-col justify-between rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-emerald-700 hover:bg-emerald-50 focus:outline-none focus:ring-4 focus:ring-emerald-200">
                <span class="text-3xl" aria-hidden="true">🔐</span><span><strong class="block text-base text-slate-900">Connexions & historique</strong><span class="mt-1 block text-sm text-slate-500">Voir qui est connecté et les connexions récentes.</span></span>
            </a>
            {% endif %}
        </nav>

        <section class="rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
            <h2 class="text-xs font-bold uppercase tracking-wider text-slate-800">Mon mot de passe</h2>
            <p class="mt-1 text-xs text-slate-500">Choisissez un nouveau mot de passe (12 caractères minimum).</p>
            <form action="{{ url_for('change_own_password') }}" method="POST" class="mt-3 grid grid-cols-1 gap-3 md:grid-cols-4">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input type="password" name="current_password" required autocomplete="current-password" placeholder="Mot de passe actuel" class="text-xs p-2 border border-slate-300 rounded">
                <input type="password" name="password" required minlength="12" autocomplete="new-password" placeholder="Nouveau mot de passe" class="text-xs p-2 border border-slate-300 rounded">
                <input type="password" name="password_confirmation" required minlength="12" autocomplete="new-password" placeholder="Confirmer le nouveau mot de passe" class="text-xs p-2 border border-slate-300 rounded">
                <button type="submit" class="bg-forest hover:bg-forest-light text-white rounded text-xs font-semibold">Modifier mon mot de passe</button>
            </form>
        </section>
        {% else %}
        <a href="{{ url_for('settings_view') }}" class="inline-flex min-h-10 items-center text-sm font-semibold text-emerald-900 hover:underline">← Retour aux réglages</a>
        {% endif %}

        {% if section == 'sites' and current_user.role == 'admin' %}
        <section class="space-y-5">
            <div class="rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
                <h2 class="text-xs font-bold uppercase tracking-wider text-slate-800">Ajouter un site</h2>
                <form action="{{ url_for('add_site') }}" method="POST" class="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_auto]">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <label class="sr-only" for="new-site-name">Nom du site</label>
                    <input id="new-site-name" type="text" name="name" required maxlength="100" placeholder="Nom du site" class="min-h-11 rounded border border-slate-300 px-3 text-sm focus:border-emerald-700 focus:outline-none">
                    <label class="sr-only" for="new-site-entity">Entité</label>
                    <select id="new-site-entity" name="entity" required class="min-h-11 rounded border border-slate-300 bg-white px-3 text-sm">
                        {% for entity in site_entities %}<option value="{{ entity }}">{{ entity }}</option>{% endfor %}
                    </select>
                    <button type="submit" class="min-h-11 rounded bg-forest px-4 py-2 text-sm font-semibold text-white hover:bg-forest-light">Ajouter le site</button>
                </form>
            </div>
            {% for entity in site_entities %}
            <div class="overflow-hidden rounded-lg border border-slate-200 bg-white shadow-sm">
                <div class="border-b border-slate-200 bg-slate-50 px-5 py-3">
                    <h2 class="text-sm font-bold text-slate-900">{{ entity }}</h2>
                </div>
                <div class="divide-y divide-slate-100">
                    {% for site in sites if site.entity == entity %}
                    <form action="{{ url_for('edit_site', site_id=site.id) }}" method="POST" class="grid grid-cols-1 gap-3 p-4 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_auto] sm:items-center">
                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                        <label class="sr-only" for="site-name-{{ site.id }}">Nom de {{ site.name }}</label>
                        <input id="site-name-{{ site.id }}" type="text" name="name" value="{{ site.name }}" required maxlength="100" class="min-h-11 rounded border border-slate-300 px-3 text-sm font-semibold focus:border-emerald-700 focus:outline-none">
                        <label class="sr-only" for="site-entity-{{ site.id }}">Entité de {{ site.name }}</label>
                        <select id="site-entity-{{ site.id }}" name="entity" required class="min-h-11 rounded border border-slate-300 bg-white px-3 text-sm">
                            {% for option in site_entities %}<option value="{{ option }}" {% if site.entity == option %}selected{% endif %}>{{ option }}</option>{% endfor %}
                        </select>
                        <button type="submit" class="min-h-11 rounded border border-emerald-200 px-4 py-2 text-sm font-semibold text-emerald-900 hover:bg-emerald-50">Enregistrer</button>
                    </form>
                    {% else %}
                    <p class="p-4 text-sm italic text-slate-500">Aucun site dans cette entité.</p>
                    {% endfor %}
                </div>
            </div>
            {% endfor %}
        </section>
        {% endif %}

        {% if section == 'locations' %}
            <div class="bg-white rounded-lg border border-slate-200 shadow-sm p-5 space-y-4">
                <h2 class="text-xs font-bold text-slate-800 uppercase tracking-wider pb-2 border-b border-slate-200 flex items-center gap-2">
                    📍 Emplacements de Stockage
                </h2>
                <form action="/add_location" method="POST" class="flex gap-2">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <input type="text" name="name" required placeholder="Nouveau lieu..." class="flex-grow text-xs p-2 border border-slate-300 rounded outline-none focus:border-emerald-700">
                    <button type="submit" class="bg-forest hover:bg-forest-light text-white px-3 py-2 rounded text-xs font-semibold transition">Ajouter</button>
                </form>

                <div class="divide-y divide-slate-100 text-xs pt-2">
                    {% for loc in locations %}
                    <div class="py-2.5 flex justify-between items-center">
                        <form action="/edit_location/{{ loc.id }}" method="POST" class="flex items-center gap-2 flex-grow mr-2">
                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                            <input type="text" name="name" value="{{ loc.name }}" required class="text-xs p-1 border border-transparent hover:border-slate-300 focus:border-emerald-700 rounded flex-grow font-semibold text-slate-700">
                            <button type="submit" class="text-emerald-800 hover:underline text-[11px] font-medium">Sauvegarder</button>
                        </form>
                        <form action="/delete_location/{{ loc.id }}" method="POST" onsubmit="return confirm('Supprimer ce lieu ?');">
                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                            <button type="submit" class="text-rose-600 hover:underline text-[11px]">Supprimer</button>
                        </form>
                    </div>
                    {% else %}
                    <p class="text-slate-400 text-xs italic">Aucun lieu configuré.</p>
                    {% endfor %}
                </div>
            </div>
        {% endif %}

        {% if section == 'equipment' %}
            <div class="bg-white rounded-lg border border-slate-200 shadow-sm p-5 space-y-4">
                <h2 class="text-xs font-bold text-slate-800 uppercase tracking-wider pb-2 border-b border-slate-200 flex items-center gap-2">
                    ⚙️ Équipements & Machines
                </h2>
                <form action="/add_equipment" method="POST" class="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,2fr)_auto]">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <input type="text" name="name" required placeholder="Nom de l'équipement..." class="w-full text-sm p-2 border border-slate-300 rounded outline-none focus:border-emerald-700">
                    <select name="location_id" class="w-full text-sm p-2 border border-slate-300 rounded bg-white">
                        <option value="">-- Rattacher à un emplacement --</option>
                        {% for loc in locations %}
                        <option value="{{ loc.id }}">{{ loc.name }}</option>
                        {% endfor %}
                    </select>
                    <button type="submit" class="min-h-10 rounded bg-forest px-4 py-2 text-sm font-semibold text-white transition hover:bg-forest-light">Ajouter un équipement</button>
                </form>

                <div class="max-w-md space-y-1">
                    <label for="equipment-search" class="block text-xs font-semibold text-slate-700">Rechercher un équipement</label>
                    <input
                        id="equipment-search"
                        type="search"
                        placeholder="Nom de machine ou emplacement…"
                        aria-label="Rechercher un équipement ou une machine"
                        aria-controls="equipment-list"
                        class="w-full rounded border border-slate-300 p-2 text-sm outline-none focus:border-emerald-700"
                    >
                    <p id="equipment-search-count" class="text-xs text-slate-500" aria-live="polite">{{ equipment|length }} équipement(s)</p>
                </div>

                <div class="overflow-x-auto rounded-lg border border-slate-200">
                <table id="equipment-list" class="w-full min-w-[700px] border-collapse text-left text-sm">
                    <thead class="bg-slate-50 text-xs uppercase tracking-wide text-slate-600">
                        <tr><th scope="col" class="px-3 py-3">Équipement / machine</th><th scope="col" class="px-3 py-3">Emplacement</th><th scope="col" class="px-3 py-3 text-right">Actions</th></tr>
                    </thead>
                    <tbody class="divide-y divide-slate-100">
                    {% for eq in equipment %}
                    <tr class="equipment-search-item" data-search="{{ eq.name }} {{ eq.loc_name or '' }}">
                        <td class="px-3 py-2.5"><form id="edit_eq_{{ eq.id }}" action="/edit_equipment/{{ eq.id }}" method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"></form><input form="edit_eq_{{ eq.id }}" type="text" name="name" value="{{ eq.name }}" required aria-label="Nom de l'équipement {{ eq.name }}" class="w-full rounded border border-slate-200 px-2 py-1.5 font-semibold text-slate-800 focus:border-emerald-700"></td>
                        <td class="px-3 py-2.5"><select form="edit_eq_{{ eq.id }}" name="location_id" aria-label="Emplacement de {{ eq.name }}" class="w-full rounded border border-slate-200 bg-white px-2 py-1.5 text-slate-700"><option value="">-- Aucun lieu --</option>{% for loc in locations %}<option value="{{ loc.id }}" {% if eq.location_id == loc.id %}selected{% endif %}>{{ loc.name }}</option>{% endfor %}</select></td>
                        <td class="whitespace-nowrap px-3 py-2.5 text-right"><button type="submit" form="edit_eq_{{ eq.id }}" class="rounded px-2 py-1.5 font-semibold text-emerald-800 hover:bg-emerald-50">Enregistrer</button><form id="del_eq_{{ eq.id }}" action="/delete_equipment/{{ eq.id }}" method="POST" class="inline" onsubmit="return confirm('Supprimer cet équipement ?');"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button type="submit" class="rounded px-2 py-1.5 font-semibold text-rose-700 hover:bg-rose-50">Supprimer</button></form></td>
                    </tr>
                    {% else %}
                    <tr id="equipment-empty"><td colspan="3" class="px-3 py-6 text-center text-sm italic text-slate-400">Aucun équipement configuré.</td></tr>
                    {% endfor %}
                    </tbody>
                </table>
                </div>
                <p id="equipment-search-empty" class="hidden text-sm italic text-slate-400" role="status">Aucun équipement ne correspond à cette recherche.</p>
            </div>
        {% endif %}
        {% if section == 'connections' and current_user.role == 'admin' %}
        <div class="space-y-6">
            <section class="overflow-hidden rounded-lg border border-slate-200 bg-white shadow-sm">
                <div class="border-b border-slate-200 px-5 py-4">
                    <h2 class="text-sm font-bold text-slate-900">Connectés actuellement</h2>
                    <p class="mt-1 text-xs text-slate-500">Une session est considérée active si elle a eu une activité au cours des 30 dernières minutes.</p>
                </div>
                <div class="overflow-x-auto">
                    <table class="w-full min-w-[600px] text-left text-sm">
                        <thead class="bg-slate-50 text-xs uppercase text-slate-600"><tr><th scope="col" class="px-4 py-3">Utilisateur</th><th scope="col" class="px-4 py-3">Connecté depuis</th><th scope="col" class="px-4 py-3">Dernière activité</th></tr></thead>
                        <tbody class="divide-y divide-slate-100">
                            {% for connection in active_sessions %}
                            <tr><td class="px-4 py-3 font-semibold text-slate-800">{{ connection.username }}</td><td class="px-4 py-3 text-slate-600">{{ connection.login_at.strftime('%d/%m/%Y %H:%M') }}</td><td class="px-4 py-3 text-slate-600">{{ connection.last_activity_at.strftime('%d/%m/%Y %H:%M') }}</td></tr>
                            {% else %}
                            <tr><td colspan="3" class="px-4 py-6 text-center text-sm italic text-slate-400">Aucune session active récemment.</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </section>
            <section class="overflow-hidden rounded-lg border border-slate-200 bg-white shadow-sm">
                <div class="border-b border-slate-200 px-5 py-4">
                    <h2 class="text-sm font-bold text-slate-900">Historique des connexions</h2>
                    <p class="mt-1 text-xs text-slate-500">Les 100 dernières connexions réussies. Les tentatives échouées ne sont pas enregistrées.</p>
                </div>
                <div class="overflow-x-auto">
                    <table class="w-full min-w-[760px] text-left text-sm">
                        <thead class="bg-slate-50 text-xs uppercase text-slate-600"><tr><th scope="col" class="px-4 py-3">Utilisateur</th><th scope="col" class="px-4 py-3">Connexion</th><th scope="col" class="px-4 py-3">Dernière activité</th><th scope="col" class="px-4 py-3">Déconnexion</th><th scope="col" class="px-4 py-3">État</th></tr></thead>
                        <tbody class="divide-y divide-slate-100">
                            {% for connection in login_history %}
                            <tr>
                                <td class="px-4 py-3 font-semibold text-slate-800">{{ connection.username }}</td>
                                <td class="px-4 py-3 text-slate-600">{{ connection.login_at.strftime('%d/%m/%Y %H:%M') }}</td>
                                <td class="px-4 py-3 text-slate-600">{{ connection.last_activity_at.strftime('%d/%m/%Y %H:%M') }}</td>
                                <td class="px-4 py-3 text-slate-600">{{ connection.logged_out_at.strftime('%d/%m/%Y %H:%M') if connection.logged_out_at else '—' }}</td>
                                <td class="px-4 py-3"><span class="rounded-full px-2 py-1 text-xs font-semibold {% if connection.logged_out_at %}bg-slate-100 text-slate-600{% elif connection.is_active %}bg-emerald-100 text-emerald-800{% else %}bg-amber-100 text-amber-800{% endif %}">{{ 'Déconnecté' if connection.logged_out_at else ('Actif' if connection.is_active else 'Expiré / inactif') }}</span></td>
                            </tr>
                            {% else %}
                            <tr><td colspan="5" class="px-4 py-6 text-center text-sm italic text-slate-400">Aucune connexion enregistrée pour le moment.</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </section>
        </div>
        {% endif %}
        {% if section == 'users' and current_user.role == 'admin' %}
        <section class="bg-white rounded-lg border border-slate-200 shadow-sm p-5 space-y-4">
            <div>
                <h2 class="text-xs font-bold text-slate-800 uppercase tracking-wider">Gestion des utilisateurs</h2>
                <p class="text-xs text-slate-500 mt-1">Les comptes sont activés par un lien personnel valable une heure. Aucun mot de passe n'est envoyé par e-mail.</p>
                <p class="mt-1 text-xs text-amber-800">La suppression d'un compte est définitive. Les mouvements de stock sont conservés, mais son nom ne sera plus associé à l'historique.</p>
                {% if not mail_sending_enabled %}<p role="alert" class="mt-2 text-xs text-rose-700">L'envoi d'e-mails n'est pas configuré. Ajoutez la clé API Brevo et l'adresse d'expéditeur vérifiée dans l'environnement du serveur.</p>{% endif %}
                <p class="mt-2 text-[11px] text-slate-500">Configuration serveur : BREVO_API_KEY, BREVO_SENDER_EMAIL, BREVO_SENDER_NAME (facultatif) et APP_BASE_URL, qui doit pointer vers l'adresse HTTPS publique de l'application.</p>
            </div>
            <form action="{{ url_for('add_user') }}" method="POST" class="grid grid-cols-1 md:grid-cols-4 gap-3">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input name="username" required minlength="3" maxlength="64" autocomplete="username" placeholder="Identifiant" title="3 à 64 caractères ; lettres, chiffres, point, tiret, souligné, @ ou +" class="text-xs p-2 border border-slate-300 rounded">
                <input type="email" name="email" required maxlength="254" autocomplete="email" placeholder="Adresse e-mail" class="text-xs p-2 border border-slate-300 rounded">
                <select name="role" class="text-xs p-2 border border-slate-300 rounded bg-white">
                    <option value="user">Utilisateur</option>
                    <option value="admin">Administrateur</option>
                </select>
                <button type="submit" class="bg-forest hover:bg-forest-light text-white rounded text-xs font-semibold">Créer et inviter</button>
            </form>
            <div class="divide-y divide-slate-100">
                {% for account in users %}
                <div class="py-3 flex flex-col gap-3">
                    <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span class="font-semibold text-slate-800">{{ account.username }}</span>
                        <span class="text-slate-500">{{ 'Administrateur' if account.role == 'admin' else 'Utilisateur' }} · {{ 'Désactivé' if not account.active else ('Mot de passe à définir' if not account.password_hash else 'Actif') }}</span>
                        {% if account.id != current_user.id %}
                        <form action="{{ url_for('toggle_user', user_id=account.id) }}" method="POST">
                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                            <button type="submit" class="text-xs font-medium {% if account.active %}text-rose-700{% else %}text-emerald-800{% endif %}">{{ 'Désactiver' if account.active else 'Réactiver' }}</button>
                        </form>
                        <form action="{{ url_for('delete_user', user_id=account.id) }}" method="POST" onsubmit="return confirm('Supprimer définitivement le compte « {{ account.username }} » ? Les mouvements de stock seront conservés sans le nom de cet utilisateur.');">
                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                            <button type="submit" class="text-xs font-medium text-rose-700 hover:underline">Supprimer</button>
                        </form>
                        {% else %}
                        <span class="text-slate-400">Votre compte</span>
                        {% endif %}
                    </div>
                    <form action="{{ url_for('update_user_email', user_id=account.id) }}" method="POST" class="flex flex-wrap gap-2">
                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                        <input type="email" name="email" value="{{ account.email or '' }}" required maxlength="254" autocomplete="email" placeholder="Adresse e-mail" class="min-w-0 flex-grow text-xs p-2 border border-slate-300 rounded">
                        <button type="submit" class="text-xs px-3 py-2 rounded bg-slate-100 hover:bg-slate-200">Enregistrer l'e-mail et envoyer le lien</button>
                    </form>
                </div>
                {% else %}
                <p class="text-slate-400 text-xs italic py-3">Aucun utilisateur.</p>
                {% endfor %}
            </div>
        </section>
        {% endif %}
    </div>
    <script>
        const equipmentSearch = document.getElementById("equipment-search");
        if (equipmentSearch) {
            const equipmentItems = Array.from(document.querySelectorAll(".equipment-search-item"));
            const emptyMessage = document.getElementById("equipment-search-empty");
            const resultCount = document.getElementById("equipment-search-count");
            const normalize = (value) => value.normalize("NFD").replace(/[\\u0300-\\u036f]/g, "").toLocaleLowerCase();
            equipmentSearch.addEventListener("input", () => {
                const query = normalize(equipmentSearch.value.trim());
                let visibleCount = 0;
                equipmentItems.forEach((item) => {
                    const matches = normalize(item.dataset.search || "").includes(query);
                    item.hidden = !matches;
                    if (matches) visibleCount += 1;
                });
                emptyMessage.classList.toggle("hidden", visibleCount > 0 || query === "");
                resultCount.textContent = `${visibleCount} équipement(s)`;
            });
        }
    </script>
"""
    + LAYOUT_FOOTER
)


# --- ROUTES FLASK ---


def calculate_total_stock_value():
  db = get_db()
  cur = db.cursor()
  cur.execute(
      """
          SELECT COALESCE(SUM(quantity * COALESCE(price, 0)), 0) AS total
          FROM articles
          WHERE site_id = %s AND archived_at IS NULL
      """,
      (g.current_site["id"],),
  )
  total = cur.fetchone()["total"]
  cur.close()
  return total


def build_monthly_close_rows(
    articles,
    movements,
    movement_summaries,
    period_start,
    period_end,
):
  states = {}
  for article in articles:
    summary = movement_summaries.get(article["id"], {})
    baseline_quantity = article["current_quantity"] - summary.get(
        "net_quantity", 0
    )
    baseline_valid = not summary.get("has_invalid_movement", False)
    if baseline_quantity < 0:
      baseline_valid = False
    if not baseline_valid:
      baseline_quantity = max(0, baseline_quantity)

    baseline_price = None
    try:
      baseline_price = Decimal(str(article["fallback_price"]))
    except (InvalidOperation, TypeError, ValueError):
      pass
    if baseline_price is not None and (
        not baseline_price.is_finite() or baseline_price < 0
    ):
      baseline_price = None

    baseline_value_known = baseline_quantity == 0 or baseline_price is not None
    baseline_value = (
        baseline_quantity * baseline_price
        if baseline_quantity and baseline_price is not None
        else Decimal("0")
    )
    baseline_estimated = baseline_quantity > 0
    states[article["id"]] = {
        "article": article,
        "quantity": baseline_quantity,
        "value": baseline_value,
        "quantity_known": baseline_valid,
        "value_known": baseline_value_known,
        "estimated": baseline_estimated,
        "estimate_status_unknown": baseline_estimated,
        "legacy_price_status_seen": False,
        "has_movement": baseline_quantity > 0,
        "baseline_quantity": baseline_quantity,
        "baseline_valid": baseline_valid,
        "last_known_price": baseline_price,
        "first_movement_date": summary.get("first_movement_date"),
        "opening": None,
        "closing": None,
        "entries_quantity": 0,
        "entries_value": Decimal("0"),
        "entries_value_known": True,
        "entries_estimated": False,
        "exits_quantity": 0,
        "exits_value": Decimal("0"),
        "exits_value_known": True,
        "exits_estimated": False,
        "issues": [],
    }

  def add_issue(state, message):
    if message not in state["issues"]:
      state["issues"].append(message)

  for state in states.values():
    if not state["baseline_valid"]:
      add_issue(
          state,
          "Impossible de reconstituer le stock initial à partir du journal et du stock actuel.",
      )
    elif state["baseline_quantity"]:
      add_issue(
          state,
          "Stock d'ouverture reconstitué ; valorisation au dernier prix connu (estimation).",
      )
      if not state["value_known"]:
        add_issue(
            state,
            "Dernier prix connu absent ou invalide pour valoriser le stock d'ouverture.",
        )

  def snapshot(state):
    quantity = state["quantity"] if state["quantity_known"] else None
    value = None
    if quantity is not None:
      if not quantity:
        value = Decimal("0")
      elif state["value_known"]:
        value = state["value"]
    return {
        "quantity": quantity,
        "value": value,
        "estimated": state["estimated"],
        "estimate_status_unknown": state["estimate_status_unknown"],
    }

  for movement in movements:
    state = states.get(movement["article_id"])
    if state is None:
      continue
    movement_date = movement["date"]
    if movement_date is None:
      state["quantity_known"] = False
      state["value_known"] = False
      add_issue(state, "Date de mouvement manquante dans l'historique.")
      continue
    if isinstance(movement_date, datetime.date) and not isinstance(
        movement_date, datetime.datetime
    ):
      movement_date = datetime.datetime.combine(
          movement_date, datetime.time.min
      )

    if state["opening"] is None and movement_date >= period_start:
      state["opening"] = snapshot(state)
    if state["closing"] is None and movement_date >= period_end:
      if state["opening"] is None:
        state["opening"] = snapshot(state)
      state["closing"] = snapshot(state)

    in_period = period_start <= movement_date < period_end
    movement_type = movement["type"]
    quantity = movement["quantity"]
    if not isinstance(quantity, int) or quantity < 0:
      state["quantity_known"] = False
      state["value_known"] = False
      if movement_date < period_end:
        add_issue(state, "Quantité de mouvement invalide.")
      state["has_movement"] = True
      continue

    if movement_type not in {"ENTREE", "SORTIE"}:
      state["quantity_known"] = False
      state["value_known"] = False
      if movement_date < period_end:
        add_issue(state, "Type de mouvement non reconnu.")
      state["has_movement"] = True
      continue

    if (
        movement_type == "SORTIE"
        and quantity > 0
        and not state["has_movement"]
    ):
      state["quantity_known"] = False
      state["value_known"] = False
      if movement_date < period_end:
        add_issue(state, "Première opération = sortie ; le stock initial n'est pas documenté.")

    if movement_type == "ENTREE":
      price = None
      try:
        price = Decimal(str(movement["unit_price"]))
      except (InvalidOperation, TypeError, ValueError):
        pass
      if price is not None and (not price.is_finite() or price < 0):
        price = None
      used_fallback_price = price is None or price == 0
      if used_fallback_price:
        try:
          price = state["last_known_price"]
          if price is None:
            price = Decimal(str(state["article"]["fallback_price"]))
        except (InvalidOperation, TypeError, ValueError):
          price = None
        if price is not None and (not price.is_finite() or price < 0):
          price = None

      if in_period:
        state["entries_quantity"] += quantity
        if quantity and price is None:
          state["entries_value_known"] = False
        elif price is not None:
          state["entries_value"] += quantity * price

      if quantity and price is None:
        state["value_known"] = False
        if movement_date < period_end:
          add_issue(state, "Prix d'entrée absent ou invalide dans l'historique.")
      elif quantity and state["value_known"]:
        state["value"] += quantity * price

      if quantity:
        if not used_fallback_price and price is not None and price > 0:
          state["last_known_price"] = price
        estimate_status = movement.get("unit_price_estimated")
        if used_fallback_price:
          state["estimated"] = True
          if in_period:
            state["entries_estimated"] = True
        if estimate_status is True:
          state["estimated"] = True
          if in_period:
            state["entries_estimated"] = True
        elif estimate_status is None:
          state["estimate_status_unknown"] = True
          if movement_date < period_end:
            state["legacy_price_status_seen"] = True
          if in_period:
            state["entries_estimated"] = True
        if used_fallback_price:
          state["estimate_status_unknown"] = True
    elif quantity:
      previous_quantity = state["quantity"]
      if in_period:
        state["exits_quantity"] += quantity
        if (
            previous_quantity < quantity
            or not state["quantity_known"]
            or not state["value_known"]
        ):
          state["exits_value_known"] = False
        elif previous_quantity:
          state["exits_value"] += (
              state["value"] * quantity / previous_quantity
          )
        if state["estimated"] or state["estimate_status_unknown"]:
          state["exits_estimated"] = True

      if quantity > previous_quantity or previous_quantity <= 0:
        state["quantity_known"] = False
        state["value_known"] = False
        if movement_date < period_end:
          add_issue(state, "Sortie supérieure au solde reconstitué.")
      elif quantity == previous_quantity:
        state["value"] = Decimal("0")
        state["value_known"] = True
        state["estimated"] = False
        state["estimate_status_unknown"] = False
      elif state["value_known"]:
        state["value"] -= state["value"] * quantity / previous_quantity

    state["quantity"] += quantity if movement_type == "ENTREE" else -quantity
    if state["quantity"] < 0:
      state["quantity_known"] = False
      state["value_known"] = False
      if movement_date < period_end:
        add_issue(state, "Solde négatif dans l'historique.")
    state["has_movement"] = True

  rows = []
  for article_id, state in states.items():
    article = state["article"]
    if state["opening"] is None:
      state["opening"] = snapshot(state)
    if state["closing"] is None:
      state["closing"] = snapshot(state)

    if (
        state["quantity_known"]
        and state["quantity"] != state["article"]["current_quantity"]
    ):
      state["quantity_known"] = False
      state["opening"]["quantity"] = None
      state["opening"]["value"] = None
      state["closing"]["quantity"] = None
      state["closing"]["value"] = None
      add_issue(
          state,
          "Le stock actuel a changé pendant la reconstitution de l'historique.",
      )

    first_movement_date = state["first_movement_date"]
    if (
        state["baseline_quantity"] == 0
        and first_movement_date is not None
        and first_movement_date >= period_end
    ):
      continue

    opening = state["opening"]
    closing = state["closing"]
    verified = opening["quantity"] is not None and closing["quantity"] is not None
    if not verified:
      status = "À vérifier"
    elif closing["quantity"] and closing["value"] is None:
      status = "Non valorisable"
    elif (
        closing["estimated"]
        or state["entries_estimated"]
        or state["exits_estimated"]
    ):
      status = "Estimé"
    elif closing["estimate_status_unknown"]:
      status = "Prix historique à contrôler"
    else:
      status = "OK"

    closing_cump = None
    if closing["quantity"] is not None and closing["value"] is not None:
      closing_cump = (
          closing["value"] / closing["quantity"]
          if closing["quantity"]
          else Decimal("0")
      )

    location_name = article.get("loc_name") or "Non assigné"
    rows.append(
        {
            "id": article_id,
            "can_edit": article.get("archived_at") is None,
            "reference": article.get("reference"),
            "name": article["name"],
            "current_quantity": article["current_quantity"],
            "current_price": article.get("current_price"),
            "location_name": location_name,
            "equipment_name": article.get("eq_name"),
            "opening_quantity": opening["quantity"],
            "opening_value": opening["value"],
            "entries_quantity": state["entries_quantity"],
            "entries_value": (
                state["entries_value"]
                if state["entries_value_known"]
                else None
            ),
            "entries_estimated": state["entries_estimated"],
            "exits_quantity": state["exits_quantity"],
            "exits_value": (
                state["exits_value"] if state["exits_value_known"] else None
            ),
            "exits_estimated": state["exits_estimated"],
            "closing_quantity": closing["quantity"],
            "closing_cump": closing_cump,
            "closing_value": closing["value"],
            "closing_estimated": closing["estimated"],
            "closing_estimate_status_unknown": closing[
                "estimate_status_unknown"
            ],
            "contains_estimated_cost": (
                closing["estimated"]
                or state["entries_estimated"]
                or state["exits_estimated"]
            ),
            "quantity_verified": verified,
            "status": status,
            "issues": " ".join(state["issues"]),
            "has_legacy_price_status_unknown": state[
                "legacy_price_status_seen"
            ],
        }
    )

  rows.sort(key=lambda row: (row["location_name"].casefold(), row["name"].casefold()))
  totals = {
      "opening_quantity": 0,
      "opening_value": Decimal("0"),
      "opening_unvalued_count": 0,
      "entries_quantity": 0,
      "entries_value": Decimal("0"),
      "entries_unvalued_count": 0,
      "exits_quantity": 0,
      "exits_value": Decimal("0"),
      "exits_unvalued_count": 0,
      "closing_quantity": 0,
      "closing_value": Decimal("0"),
      "unverified_count": 0,
      "unvalued_count": 0,
      "legacy_price_status_count": 0,
      "estimated_count": 0,
      "unassigned_location_count": 0,
      "unassigned_equipment_count": 0,
  }
  for row in rows:
    if row["location_name"] == "Non assigné":
      totals["unassigned_location_count"] += 1
    if not row["equipment_name"]:
      totals["unassigned_equipment_count"] += 1
    if not row["quantity_verified"]:
      totals["unverified_count"] += 1
      continue

    totals["opening_quantity"] += row["opening_quantity"]
    totals["entries_quantity"] += row["entries_quantity"]
    totals["exits_quantity"] += row["exits_quantity"]
    totals["closing_quantity"] += row["closing_quantity"]

    if row["opening_value"] is not None:
      totals["opening_value"] += row["opening_value"]
    elif row["opening_quantity"]:
      totals["opening_unvalued_count"] += 1

    if row["entries_value"] is not None:
      totals["entries_value"] += row["entries_value"]
    elif row["entries_quantity"]:
      totals["entries_unvalued_count"] += 1

    if row["exits_value"] is not None:
      totals["exits_value"] += row["exits_value"]
    elif row["exits_quantity"]:
      totals["exits_unvalued_count"] += 1

    if row["closing_value"] is not None:
      totals["closing_value"] += row["closing_value"]
    elif row["closing_quantity"]:
      totals["unvalued_count"] += 1

    if row["has_legacy_price_status_unknown"]:
      totals["legacy_price_status_count"] += 1
    if row["contains_estimated_cost"]:
      totals["estimated_count"] += 1

  return rows, totals


def build_monthly_location_summaries(monthly_close_rows):
  summaries = {}
  total_value = Decimal("0")
  total_estimated = False
  for row in monthly_close_rows:
    location_name = row["location_name"] or "Non assigné"
    summary = summaries.setdefault(
        location_name,
        {
            "location_name": location_name,
            "closing_value": Decimal("0"),
            "estimated": False,
        },
    )
    closing_value = row["closing_value"]
    estimated = row["status"] != "OK"
    if closing_value is None:
      quantity = row["closing_quantity"]
      if quantity is None:
        quantity = row["current_quantity"]
      try:
        price = Decimal(str(row["current_price"]))
      except (InvalidOperation, TypeError, ValueError):
        price = Decimal("0")
      if not price.is_finite() or price < 0:
        price = Decimal("0")
      closing_value = Decimal(quantity) * price
      estimated = True
    summary["closing_value"] += closing_value
    summary["estimated"] = summary["estimated"] or estimated
    total_value += closing_value
    total_estimated = total_estimated or estimated

  return sorted(
      summaries.values(), key=lambda summary: summary["location_name"].casefold()
  ), total_value, total_estimated


@app.route("/")
def home():
  cur = get_db().cursor()
  cur.execute(
      """
          SELECT COUNT(*) AS article_count,
                 COUNT(*) FILTER (WHERE quantity = 0) AS out_of_stock_count
          FROM articles
          WHERE site_id = %s AND archived_at IS NULL
      """,
      (g.current_site["id"],),
  )
  site_summary = cur.fetchone()
  cur.close()
  return render_template_string(
      DASHBOARD_TEMPLATE,
      active_page="home",
      total_stock_value=calculate_total_stock_value(),
      article_count=site_summary["article_count"],
      out_of_stock_count=site_summary["out_of_stock_count"],
  )


@app.route("/stock/print")
def stock_print_view():
  db = get_db()
  cur = db.cursor()
  cur.execute(
      "SELECT id, name FROM locations WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  locations = cur.fetchall()
  location_id = optional_integer(request.args.get("loc_filter"), "loc_filter")

  query = """
      SELECT a.*, COALESCE(l.name, equipment_location.name, 'Non assigné') AS loc_name,
             e.name AS equipment_name
      FROM articles a
      LEFT JOIN locations l ON a.location_id = l.id
      LEFT JOIN equipment e ON a.equipment_id = e.id
      LEFT JOIN locations equipment_location ON e.location_id = equipment_location.id
      WHERE a.site_id = %s AND a.archived_at IS NULL
  """
  params = [g.current_site["id"]]
  if location_id:
    query += " AND COALESCE(a.location_id, e.location_id) = %s"
    params.append(location_id)
  query += " ORDER BY loc_name ASC, a.name ASC, a.id ASC"
  cur.execute(query, params)
  articles = cur.fetchall()
  cur.close()

  grouped_dict = {}
  for article in articles:
    item = dict(article)
    item["qr_code_data"] = article_qr_code_data(
        APP_BASE_URL + url_for(
            "entry_form", article_id=item["id"], mode="choose",
            site_id=item["site_id"],
        )
    )
    location_name = item["loc_name"]
    if location_name not in grouped_dict:
      grouped_dict[location_name] = []
    grouped_dict[location_name].append(item)

  grouped_articles = [
      {"location_name": location_name, "items": items}
      for location_name, items in grouped_dict.items()
  ]
  return render_template_string(
      PRINT_STOCK_TEMPLATE,
      active_page="stock",
      total_stock_value=calculate_total_stock_value(),
      locations=locations,
      current_location_id=location_id,
      grouped_articles=grouped_articles,
      article_count=len(articles),
  )


@app.route("/entry")
def entry_form():
  mode = request.args.get("mode", "")
  if mode not in {"", "choose", "entry", "exit"}:
    abort(400, description="Mode de mouvement invalide.")
  if mode == "exit":
    return redirect(
        url_for(
            "stock_exit",
            article_id=request.args.get("article_id"),
            site_id=request.args.get("site_id"),
        )
    )

  db = get_db()
  cur = db.cursor()
  cur.execute(
      "SELECT * FROM locations WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  locations = cur.fetchall()
  cur.execute(
      "SELECT * FROM equipment WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  equipment = cur.fetchall()
  cur.execute(
      "SELECT a.*, l.name as loc_name FROM articles a LEFT JOIN locations l ON"
      " a.location_id = l.id WHERE a.site_id = %s AND a.archived_at IS NULL ORDER BY a.name",
      (g.current_site["id"],),
  )
  articles = cur.fetchall()
  cur.close()
  total_val = calculate_total_stock_value()
  today_str = datetime.date.today().strftime("%Y-%m-%d")
  preselected_article_id = optional_integer(
      request.args.get("article_id"), "article_id"
  )
  selected_article = next(
      (
          item
          for item in articles
          if item["id"] == preselected_article_id
      ),
      None,
  )
  if mode == "choose":
    if selected_article is None:
      abort(404, description="Article introuvable sur le site sélectionné.")
    return render_template_string(
        OPERATION_CHOICE_TEMPLATE,
        active_page="entry",
        selected_article=selected_article,
        total_stock_value=total_val,
    )
  return render_template_string(
      ENTRY_TEMPLATE,
      active_page="entry",
      operation_page="entry",
      locations=locations,
      equipment=equipment,
      articles=articles,
      total_stock_value=total_val,
      today_date=today_str,
      preselected_article_id=preselected_article_id,
      preselected_article_found=any(
          item["id"] == preselected_article_id for item in articles
      ),
      selected_article=selected_article,
      start_entry_mode=mode == "entry",
      search_query="",
      search_results=[],
  )


@app.route("/exit")
def stock_exit():
  preselected_article_id = optional_integer(
      request.args.get("article_id"), "article_id"
  )
  exit_method = request.args.get("method", "")
  if not exit_method and preselected_article_id:
    exit_method = "qr"
  if exit_method not in {"", "keyword", "qr", "location", "equipment"}:
    abort(400, description="Méthode de recherche invalide.")
  search_query = (
      request.args.get("q", "").strip() if exit_method == "keyword" else ""
  )
  current_location_id = optional_integer(
      request.args.get("location_id") if exit_method == "location" else None,
      "location_id",
  )
  current_equipment_id = optional_integer(
      request.args.get("equipment_id") if exit_method == "equipment" else None,
      "equipment_id",
  )
  db = get_db()
  cur = db.cursor()
  cur.execute(
      "SELECT id, name FROM locations WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  locations = cur.fetchall()
  cur.execute(
      "SELECT id, name FROM equipment WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  equipment = cur.fetchall()

  article_query = """
      SELECT a.*, COALESCE(l.name, equipment_location.name) AS loc_name
      FROM articles a
      LEFT JOIN locations l ON l.id = a.location_id
      LEFT JOIN equipment e ON e.id = a.equipment_id
      LEFT JOIN locations equipment_location ON equipment_location.id = e.location_id
      WHERE a.site_id = %s AND a.archived_at IS NULL
  """
  article_params = [g.current_site["id"]]
  if exit_method == "location" and current_location_id:
    article_query += " AND COALESCE(a.location_id, e.location_id) = %s"
    article_params.append(current_location_id)
  if exit_method == "equipment" and current_equipment_id:
    article_query += " AND a.equipment_id = %s"
    article_params.append(current_equipment_id)
  if search_query:
    for term in search_query.split():
      escaped_term = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
      article_query += """
          AND (a.name ILIKE %s OR COALESCE(a.reference, '') ILIKE %s)
      """
      article_params.extend([f"%{escaped_term}%", f"%{escaped_term}%"])
  if exit_method == "qr":
    if preselected_article_id:
      article_query += " AND a.id = %s"
      article_params.append(preselected_article_id)
    else:
      article_query += " AND FALSE"
  elif exit_method == "location" and not current_location_id:
    article_query += " AND FALSE"
  elif exit_method == "equipment" and not current_equipment_id:
    article_query += " AND FALSE"
  elif exit_method == "keyword" and not search_query:
    article_query += " AND FALSE"
  article_query += " ORDER BY a.name"
  if exit_method == "keyword" and search_query:
    article_query += " LIMIT 50"
  cur.execute(article_query, article_params)
  articles = cur.fetchall()
  search_results = articles if search_query else []
  selected_article = next(
      (item for item in articles if item["id"] == preselected_article_id),
      None,
  )
  if preselected_article_id and selected_article is None:
    cur.execute(
        """
            SELECT a.*, COALESCE(l.name, equipment_location.name) AS loc_name
            FROM articles a
            LEFT JOIN locations l ON l.id = a.location_id
            LEFT JOIN equipment e ON e.id = a.equipment_id
            LEFT JOIN locations equipment_location ON equipment_location.id = e.location_id
            WHERE a.id = %s AND a.site_id = %s AND a.archived_at IS NULL
        """,
        (preselected_article_id, g.current_site["id"]),
    )
    selected_article = cur.fetchone()
    if selected_article:
      articles.insert(0, selected_article)
  cur.close()
  return render_template_string(
      ENTRY_TEMPLATE,
      active_page="exit",
      operation_page="exit",
      articles=articles,
      locations=locations,
      equipment=equipment,
      current_location_id=current_location_id,
      current_equipment_id=current_equipment_id,
      exit_method=exit_method,
      total_stock_value=calculate_total_stock_value(),
      preselected_article_id=preselected_article_id,
      preselected_article_found=selected_article is not None,
      selected_article=selected_article,
      start_entry_mode=False,
      search_query=search_query,
      search_results=search_results,
  )


@app.route("/stock")
def stock_view():
  db = get_db()
  cur = db.cursor()
  cur.execute(
      "SELECT * FROM locations WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  locations = cur.fetchall()
  cur.execute(
      "SELECT * FROM equipment WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  equipment = cur.fetchall()

  search_query = request.args.get("search", "").strip()
  loc_filter = optional_integer(request.args.get("loc_filter"), "loc_filter")
  eq_filter = optional_integer(request.args.get("eq_filter"), "eq_filter")
  stock_status = request.args.get("stock_status", "")
  if stock_status not in {"", "out", "archived"}:
    abort(400, description="Filtre de disponibilité invalide.")

  query = """
        SELECT a.*, COALESCE(l.name, equipment_location.name, 'Non assigné') as loc_name, e.name as eq_name 
        FROM articles a
        LEFT JOIN locations l ON a.location_id = l.id
        LEFT JOIN equipment e ON a.equipment_id = e.id
        LEFT JOIN locations equipment_location ON e.location_id = equipment_location.id
        WHERE a.site_id = %s
    """
  params = [g.current_site["id"]]
  query += (
      " AND a.archived_at IS NOT NULL"
      if stock_status == "archived"
      else " AND a.archived_at IS NULL"
  )

  if search_query:
    search_terms = search_query.split()
    for term in search_terms:
      escaped_term = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
      query += " AND (a.name ILIKE %s OR COALESCE(a.reference, '') ILIKE %s)"
      params.extend([f"%{escaped_term}%", f"%{escaped_term}%"])
  if loc_filter:
    query += " AND COALESCE(a.location_id, e.location_id) = %s"
    params.append(loc_filter)
  if eq_filter:
    query += " AND a.equipment_id = %s"
    params.append(eq_filter)
  if stock_status == "out":
    query += " AND a.quantity = 0"

  query += " ORDER BY loc_name ASC, a.name ASC"
  cur.execute(query, params)
  articles = cur.fetchall()
  cur.close()

  show_rupture_popup = False
  rupture_articles = []
  rupture_count = 0
  rupture_popup_key = f"_rupture_popup_seen_{g.current_site['id']}"
  if not session.get(rupture_popup_key):
    cur = db.cursor()
    cur.execute(
        "SELECT COUNT(*) AS count FROM articles WHERE site_id = %s AND quantity = 0 AND archived_at IS NULL",
        (g.current_site["id"],),
    )
    rupture_count = cur.fetchone()["count"]
    if rupture_count:
      cur.execute("""
          SELECT a.name, a.reference, COALESCE(l.name, 'Non assigné') AS loc_name
          FROM articles a
          LEFT JOIN locations l ON a.location_id = l.id
          WHERE a.site_id = %s AND a.quantity = 0 AND a.archived_at IS NULL
          ORDER BY a.name ASC
          LIMIT 50
      """, (g.current_site["id"],))
      rupture_articles = cur.fetchall()
      show_rupture_popup = True
    cur.close()
    session[rupture_popup_key] = True

  total_stock_value = calculate_total_stock_value()
  matched_article_count = len(articles)
  in_stock_count = sum(1 for item in articles if item["quantity"] > 0)

  # Groupement dynamique strict par lieu de stockage sous forme de listes de dictionnaires
  grouped_dict = {}
  for item in articles:
    loc_name = item["loc_name"]
    if loc_name not in grouped_dict:
      grouped_dict[loc_name] = {"items": [], "total_value": 0.0}
    grouped_dict[loc_name]["items"].append(item)
    grouped_dict[loc_name]["total_value"] += item["quantity"] * (
        item["price"] or 0.0
    )

  grouped_articles = [
      {
          "location_name": loc_name,
          "items": list(data["items"]),
          "total_value": data["total_value"],
      }
      for loc_name, data in grouped_dict.items()
  ]

  return render_template_string(
      STOCK_TEMPLATE,
      active_page="stock",
      locations=locations,
      equipment=equipment,
      grouped_articles=grouped_articles,
      search_query=search_query,
      matched_article_count=matched_article_count,
      in_stock_count=in_stock_count,
      current_stock_status=stock_status,
      current_loc=loc_filter,
      current_eq=eq_filter,
      total_stock_value=total_stock_value,
      show_rupture_popup=show_rupture_popup,
      rupture_articles=rupture_articles,
      rupture_count=rupture_count,
  )


@app.route("/movements")
def movement_report():
  page_size = 50
  today = datetime.date.today()
  default_from = today.replace(day=1)
  date_from_text = request.args.get("date_from", default_from.isoformat())
  date_to_text = request.args.get("date_to", today.isoformat())
  try:
    date_from = datetime.date.fromisoformat(date_from_text)
    date_to = datetime.date.fromisoformat(date_to_text)
  except ValueError:
    abort(400, description="La période demandée est invalide.")
  if date_from > date_to:
    abort(400, description="La date de début doit précéder ou égaler la date de fin.")
  current_article_id = optional_integer(
      request.args.get("article_id"), "article_id"
  )
  requested_page = optional_integer(request.args.get("page"), "page") or 1

  db = get_db()
  cur = db.cursor()
  cur.execute(
      "SELECT id, name, reference FROM articles WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  articles = cur.fetchall()
  where_clause = "a.site_id = %s AND m.date >= %s AND m.date < %s + INTERVAL '1 day'"
  params = [g.current_site["id"], date_from, date_to]
  if current_article_id:
    where_clause += " AND m.article_id = %s"
    params.append(current_article_id)
  cur.execute(
      """
          SELECT COUNT(*) AS total_count,
                 COALESCE(
                     SUM(
                         m.quantity
                         * CASE WHEN m.unit_price IS NULL THEN a.price ELSE m.unit_price END
                     ),
                     0
                 ) AS total_value
          FROM movements m
          LEFT JOIN articles a ON a.id = m.article_id
          WHERE
      """ + where_clause,
      params,
  )
  movement_summary = cur.fetchone()
  total_movement_count = movement_summary["total_count"]
  total_pages = max(1, (total_movement_count + page_size - 1) // page_size)
  current_page = min(requested_page, total_pages)

  query = """
      SELECT m.id, m.type, m.quantity, m.reason, m.date, m.supplier,
             m.invoice_number, a.name AS article_name, a.reference,
             m.performed_by_user_id AS actor_user_id,
             u.username AS actor_username,
             m.unit_price AS recorded_unit_price,
             m.unit_price IS NULL AS uses_current_price,
             CASE WHEN m.unit_price IS NULL THEN a.price ELSE m.unit_price END
                 AS unit_price
      FROM movements m
      LEFT JOIN articles a ON a.id = m.article_id
      LEFT JOIN users u ON u.id = m.performed_by_user_id
      WHERE
  """ + where_clause
  query += " ORDER BY m.date DESC, m.id DESC LIMIT %s OFFSET %s"
  page_params = [*params, page_size, (current_page - 1) * page_size]
  cur.execute(query, page_params)
  movements = cur.fetchall()
  cur.close()

  total_movement_value = movement_summary["total_value"] or 0.0
  for movement in movements:
    unit_price = movement["unit_price"]
    movement["movement_value"] = (
        movement["quantity"] * unit_price if unit_price is not None else None
    )

  return render_template_string(
      MOVEMENTS_TEMPLATE,
      active_page="movements",
      articles=articles,
      movements=movements,
      date_from=date_from.isoformat(),
      date_to=date_to.isoformat(),
      current_article_id=current_article_id,
      total_movement_value=total_movement_value,
      total_movement_count=total_movement_count,
      current_page=current_page,
      total_pages=total_pages,
      has_previous_page=current_page > 1,
      has_next_page=current_page < total_pages,
      total_stock_value=calculate_total_stock_value(),
  )


@app.route("/monthly-close")
def monthly_close():
  today = datetime.date.today()
  current_month_start = today.replace(day=1)
  current_month_key = current_month_start.strftime("%Y-%m")
  previous_month = current_month_start - datetime.timedelta(days=1)
  month_key = request.args.get(
      "month", previous_month.replace(day=1).strftime("%Y-%m")
  )
  current_status = request.args.get("status", "")
  valid_statuses = {
      "",
      "OK",
      "Estimé",
      "À vérifier",
      "Non valorisable",
      "Prix historique à contrôler",
  }
  if current_status not in valid_statuses:
    abort(400, description="Le statut demandé est invalide.")
  if not re.fullmatch(r"\d{4}-\d{2}", month_key):
    abort(400, description="Le mois demandé est invalide.")
  try:
    month_start_date = datetime.date.fromisoformat(f"{month_key}-01")
  except ValueError:
    abort(400, description="Le mois demandé est invalide.")
  if month_start_date > current_month_start:
    abort(400, description="La clôture ne peut pas porter sur un mois futur.")

  if month_start_date.month == 12:
    next_month_date = datetime.date(month_start_date.year + 1, 1, 1)
  else:
    next_month_date = datetime.date(
        month_start_date.year, month_start_date.month + 1, 1
    )
  period_start = datetime.datetime.combine(
      month_start_date, datetime.time.min
  )
  period_end = datetime.datetime.combine(next_month_date, datetime.time.min)
  month_names = (
      "janvier", "février", "mars", "avril", "mai", "juin",
      "juillet", "août", "septembre", "octobre", "novembre", "décembre",
  )
  period_label = f"{month_names[month_start_date.month - 1]} {month_start_date.year}"
  period_end_date = next_month_date - datetime.timedelta(days=1)
  db = get_db()
  cur = db.cursor()
  cur.execute("""
      SELECT a.id, a.name, a.reference, a.archived_at,
             a.quantity AS current_quantity,
             a.price AS current_price,
             COALESCE(
                 (
                     SELECT m.unit_price
                     FROM movements m
                     WHERE m.article_id = a.id
                       AND m.type = 'ENTREE'
                       AND m.unit_price > 0
                       AND m.date < %s
                     ORDER BY m.date DESC, m.id DESC
                     LIMIT 1
                 ),
                 NULLIF(a.price, 0)
             ) AS fallback_price,
             COALESCE(l.name, equipment_location.name) AS loc_name,
             e.name AS eq_name
      FROM articles a
      LEFT JOIN locations l ON l.id = a.location_id
      LEFT JOIN equipment e ON e.id = a.equipment_id
      LEFT JOIN locations equipment_location ON equipment_location.id = e.location_id
      WHERE a.site_id = %s
        AND (a.archived_at IS NULL OR a.archived_at >= %s)
      ORDER BY COALESCE(l.name, equipment_location.name, 'Non assigné'), a.name
  """, (period_start, g.current_site["id"], period_end))
  articles = cur.fetchall()
  cur.execute(
      "SELECT COUNT(*) AS count FROM movements WHERE article_id IS NULL AND date < %s",
      (period_end,),
  )
  orphaned_movement_count = cur.fetchone()["count"]
  cur.execute("""
      SELECT article_id,
             COALESCE(
                 SUM(
                     CASE
                         WHEN type = 'ENTREE' THEN quantity
                         WHEN type = 'SORTIE' THEN -quantity
                         ELSE 0
                     END
                 ),
                 0
             ) AS net_quantity,
             MIN(date) AS first_movement_date,
             BOOL_OR(
                 type NOT IN ('ENTREE', 'SORTIE')
                 OR quantity < 0
                 OR date IS NULL
             ) AS has_invalid_movement
      FROM movements
      WHERE article_id IS NOT NULL
        AND article_id IN (
            SELECT id FROM articles
            WHERE site_id = %s
              AND (archived_at IS NULL OR archived_at >= %s)
        )
        AND (date <= CURRENT_TIMESTAMP OR date IS NULL)
      GROUP BY article_id
  """, (g.current_site["id"], period_end))
  movement_summaries = {
      summary["article_id"]: summary for summary in cur.fetchall()
  }
  cur.close()

  movement_cur = db.cursor(
      name=f"monthly_close_{secrets.token_hex(8)}"
  )
  movement_cur.itersize = 1000
  movement_cur.execute("""
      SELECT article_id, type, quantity, unit_price,
             unit_price_estimated, date
      FROM movements
      WHERE article_id IN (
          SELECT id FROM articles
          WHERE site_id = %s
            AND (archived_at IS NULL OR archived_at >= %s)
      )
        AND date <= CURRENT_TIMESTAMP
      ORDER BY article_id, date, id
  """, (g.current_site["id"], period_end))
  monthly_close_rows, totals = build_monthly_close_rows(
      articles,
      movement_cur,
      movement_summaries,
      period_start,
      period_end,
  )
  movement_cur.close()
  article_name_counts = {}
  for row in monthly_close_rows:
    normalized_name = row["name"].strip().casefold()
    article_name_counts[normalized_name] = (
        article_name_counts.get(normalized_name, 0) + 1
    )
  duplicate_name_count = sum(
      count > 1 for count in article_name_counts.values()
  )

  if request.args.get("view") == "locations":
    (
        location_summary_rows,
        location_summary_totals,
        location_summary_totals_estimated,
    ) = (
        build_monthly_location_summaries(monthly_close_rows)
    )
    return render_template_string(
        MONTHLY_LOCATION_SUMMARY_TEMPLATE,
        active_page="monthly_close",
        total_stock_value=calculate_total_stock_value(),
        location_summary_rows=location_summary_rows,
        location_summary_totals=location_summary_totals,
        location_summary_totals_estimated=location_summary_totals_estimated,
        month_key=month_key,
        period_label=period_label,
        period_start_label=month_start_date.strftime("%d/%m/%Y"),
        period_end_label=period_end_date.strftime("%d/%m/%Y"),
        generated_at=datetime.datetime.now().strftime("%d/%m/%Y %H:%M"),
        current_month=month_start_date == current_month_start,
    )

  filtered_monthly_close_rows = [
      row
      for row in monthly_close_rows
      if not current_status or row["status"] == current_status
  ]
  return render_template_string(
      MONTHLY_CLOSE_TEMPLATE,
      active_page="monthly_close",
      total_stock_value=calculate_total_stock_value(),
      monthly_close_rows=monthly_close_rows,
      filtered_monthly_close_rows=filtered_monthly_close_rows,
      current_status=current_status,
      month_key=month_key,
      current_month_key=current_month_key,
      period_label=period_label,
      period_start_label=month_start_date.strftime("%d/%m/%Y"),
      period_end_label=period_end_date.strftime("%d/%m/%Y"),
      generated_at=datetime.datetime.now().strftime("%d/%m/%Y %H:%M"),
      current_month=month_start_date == current_month_start,
      orphaned_movement_count=orphaned_movement_count,
      duplicate_name_count=duplicate_name_count,
      **totals,
  )


@app.route("/edit/<int:id>", methods=["GET", "POST"])
def edit_article(id):
  db = get_db()
  cur = db.cursor()
  return_month = request.args.get("return_month")
  return_status = request.args.get("return_status", "")

  if request.method == "POST":
    name = request.form.get("name", "").strip()
    if not name:
      abort(400, description="Le nom de l'article est obligatoire.")
    reference = request.form.get("reference")
    quantity = form_integer("quantity", minimum=0)
    min_threshold = form_integer("min_threshold", default=2, minimum=0)
    price = form_price()
    is_estimated_price = 1 if "is_estimated_price" in request.form else 0
    supplier = request.form.get("supplier")
    invoice_number = request.form.get("invoice_number")
    entry_date = request.form.get("entry_date") or None
    if entry_date:
      try:
        entry_date = datetime.date.fromisoformat(entry_date)
      except ValueError:
        abort(400, description="La date d'entrée est invalide.")
    location_id = optional_integer(request.form.get("location_id"), "location_id")
    equipment_id = optional_integer(request.form.get("equipment_id"), "equipment_id")
    validate_site_assignment(cur, "locations", location_id, "L’emplacement")
    validate_site_assignment(cur, "equipment", equipment_id, "L’équipement")

    cur.execute(
        "SELECT quantity, price FROM articles WHERE id = %s AND site_id = %s AND archived_at IS NULL FOR UPDATE",
        (id, g.current_site["id"]),
    )
    article = cur.fetchone()
    if article is None:
      abort(404)
    old_quantity = article["quantity"]
    filename = save_uploaded_image(request.files.get("photo"))
    if filename:
      cur.execute(
          """
              UPDATE articles SET name=%s, reference=%s, quantity=%s, min_threshold=%s, price=%s,
              is_estimated_price=%s, supplier=%s, invoice_number=%s, entry_date=%s, location_id=%s,
              equipment_id=%s, image_filename=%s WHERE id=%s AND site_id=%s AND archived_at IS NULL
          """,
          (
              name, reference, quantity, min_threshold, price, is_estimated_price,
              supplier, invoice_number, entry_date, location_id, equipment_id,
              filename, id, g.current_site["id"],
          ),
      )
    else:
      cur.execute(
          """
              UPDATE articles SET name=%s, reference=%s, quantity=%s, min_threshold=%s, price=%s,
              is_estimated_price=%s, supplier=%s, invoice_number=%s, entry_date=%s, location_id=%s,
              equipment_id=%s WHERE id=%s AND site_id=%s AND archived_at IS NULL
          """,
          (
              name, reference, quantity, min_threshold, price, is_estimated_price,
              supplier, invoice_number, entry_date, location_id, equipment_id,
              id, g.current_site["id"],
          ),
      )
    quantity_delta = quantity - old_quantity
    if quantity_delta:
      cur.execute(
          """
              INSERT INTO movements
                  (article_id, performed_by_user_id, type, quantity, unit_price,
                   unit_price_estimated, reason, date)
              VALUES (%s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
          """,
          (
              id,
              g.current_user["id"],
              "ENTREE" if quantity_delta > 0 else "SORTIE",
              abs(quantity_delta),
              price,
              bool(is_estimated_price),
              "Correction de stock via modification de l'article",
          ),
      )

    db.commit()
    cur.close()
    return redirect(url_for(
        "edit_article",
        id=id,
        return_month=return_month,
        return_status=return_status,
    ))

  cur.execute(
      "SELECT * FROM articles WHERE id = %s AND site_id = %s AND archived_at IS NULL",
      (id, g.current_site["id"]),
  )
  article = cur.fetchone()
  if article is None:
    cur.close()
    abort(404)
  cur.execute(
      "SELECT * FROM locations WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  locations = cur.fetchall()
  cur.execute(
      "SELECT * FROM equipment WHERE site_id = %s ORDER BY name",
      (g.current_site["id"],),
  )
  equipment = cur.fetchall()
  cur.execute("SELECT id, name FROM sites ORDER BY name")
  sites = cur.fetchall()
  cur.execute("SELECT id, name, site_id FROM locations ORDER BY site_id, name")
  destination_locations = cur.fetchall()
  cur.close()
  total_val = calculate_total_stock_value()

  return render_template_string(
      EDIT_ARTICLE_TEMPLATE,
      active_page="stock",
      print_qr_page=True,
      article=article,
      locations=locations,
      equipment=equipment,
      sites=sites,
      destination_locations=destination_locations,
      total_stock_value=total_val,
      article_created=request.args.get("created") == "1",
      qr_code_data=article_qr_code_data(
          APP_BASE_URL + url_for(
              "entry_form", article_id=id, mode="choose",
              site_id=g.current_site["id"],
          )
      ),
      return_month=return_month,
      return_status=return_status,
  )


@app.route("/settings")
def settings_view():
  section = request.args.get("section", "home")
  if section not in {"home", "sites", "locations", "equipment", "users", "connections"}:
    abort(404)
  if section in {"sites", "users", "connections"}:
    require_admin()

  db = get_db()
  cur = db.cursor()
  locations = []
  equipment = []
  users = []
  sites = []
  active_sessions = []
  login_history = []
  if section == "sites":
    cur.execute("SELECT id, name, entity FROM sites ORDER BY entity, name")
    sites = cur.fetchall()
  if section in {"locations", "equipment"}:
    cur.execute(
        "SELECT * FROM locations WHERE site_id = %s ORDER BY name",
        (g.current_site["id"],),
    )
    locations = cur.fetchall()
  if section == "equipment":
    cur.execute("""
          SELECT e.*, l.name as loc_name 
          FROM equipment e 
          LEFT JOIN locations l ON e.location_id = l.id 
          WHERE e.site_id = %s
          ORDER BY e.name
      """, (g.current_site["id"],))
    equipment = cur.fetchall()
  if section == "users":
    cur.execute(
        "SELECT id, username, email, password_hash, role, active FROM users ORDER BY username"
    )
    users = cur.fetchall()
  if section == "connections":
    cur.execute("""
          SELECT username, login_at, last_activity_at
          FROM user_login_sessions
          WHERE logged_out_at IS NULL
            AND last_activity_at >= CURRENT_TIMESTAMP - INTERVAL '30 minutes'
          ORDER BY last_activity_at DESC
      """)
    active_sessions = cur.fetchall()
    cur.execute("""
          SELECT username, login_at, last_activity_at, logged_out_at,
                 (
                     logged_out_at IS NULL
                     AND last_activity_at >= CURRENT_TIMESTAMP - INTERVAL '30 minutes'
                 ) AS is_active
          FROM user_login_sessions
          ORDER BY login_at DESC, id DESC
          LIMIT 100
      """)
    login_history = cur.fetchall()
  cur.close()
  total_val = calculate_total_stock_value()
  return render_template_string(
      SETTINGS_TEMPLATE,
      active_page="settings",
      section=section,
      locations=locations,
      equipment=equipment,
      users=users,
      sites=sites,
      site_entities=SITE_ENTITIES,
      active_sessions=active_sessions,
      login_history=login_history,
      current_user=g.current_user,
      total_stock_value=total_val,
      mail_sending_enabled=mail_sending_enabled(),
  )


def validate_site_form():
  name = request.form.get("name", "").strip()
  entity = request.form.get("entity", "")
  if not name or len(name) > 100:
    abort(400, description="Le nom du site doit contenir de 1 à 100 caractères.")
  if entity not in SITE_ENTITIES:
    abort(400, description="L’entité sélectionnée est invalide.")
  return name, entity


@app.route("/sites/add", methods=["POST"])
def add_site():
  require_admin()
  name, entity = validate_site_form()
  db = get_db()
  cur = db.cursor()
  try:
    cur.execute(
        "INSERT INTO sites (name, entity) VALUES (%s, %s)",
        (name, entity),
    )
  except psycopg.errors.UniqueViolation:
    db.rollback()
    cur.close()
    flash(f"Un site nommé « {name} » existe déjà.", "error")
    return redirect(url_for("settings_view", section="sites"))
  db.commit()
  cur.close()
  flash(f"Le site « {name} » a été ajouté à l’entité « {entity} ».", "success")
  return redirect(url_for("settings_view", section="sites"))


@app.route("/sites/<int:site_id>/edit", methods=["POST"])
def edit_site(site_id):
  require_admin()
  name, entity = validate_site_form()
  db = get_db()
  cur = db.cursor()
  try:
    cur.execute(
        "UPDATE sites SET name = %s, entity = %s WHERE id = %s",
        (name, entity, site_id),
    )
  except psycopg.errors.UniqueViolation:
    db.rollback()
    cur.close()
    flash(f"Un autre site nommé « {name} » existe déjà.", "error")
    return redirect(url_for("settings_view", section="sites"))
  if cur.rowcount == 0:
    cur.close()
    abort(404)
  db.commit()
  cur.close()
  flash(f"Le site « {name} » a été modifié.", "success")
  return redirect(url_for("settings_view", section="sites"))


@app.route("/users/add", methods=["POST"])
def add_user():
  require_admin()
  username = request.form.get("username", "").strip().lower()
  email = request.form.get("email", "").strip().lower()
  role = request.form.get("role", "user")
  if not re.fullmatch(r"[\w.@+-]{3,64}", username):
    abort(
        400,
        description=(
            "Identifiant invalide : utilisez 3 à 64 caractères sans espace "
            "(lettres, chiffres, point, tiret, souligné, @ ou +)."
        ),
    )
  if not is_valid_email_address(email):
    abort(400, description="Adresse e-mail invalide.")
  if role not in {"user", "admin"}:
    abort(400, description="Rôle utilisateur invalide.")

  db = get_db()
  cur = db.cursor()
  cur.execute(
      """
          INSERT INTO users (username, email, password_hash, role)
          VALUES (%s, %s, NULL, %s)
          ON CONFLICT DO NOTHING
          RETURNING id
      """,
      (username, email, role),
  )
  account = cur.fetchone()
  if account is None:
    db.rollback()
    cur.close()
    flash("Cet identifiant existe déjà.", "error")
    return redirect(url_for("settings_view", section="users"))
  db.commit()
  cur.close()
  try:
    issue_password_link(
        account["id"], email, username, "Créer"
    )
  except (RuntimeError, OSError) as error:
    app.logger.warning(
        "Could not deliver a new-user password email (%s): %s",
        type(error).__name__,
        error,
    )
    flash(
        f"Le compte « {username} » a été créé, mais l'e-mail n'a pas pu être envoyé. "
        "Vérifiez la configuration Brevo puis renvoyez le lien.",
        "error",
    )
    return redirect(url_for("settings_view", section="users"))
  flash(f"Le compte « {username} » a été créé et le lien envoyé à {email}.", "success")
  return redirect(url_for("settings_view", section="users"))


@app.route("/users/<int:user_id>/toggle", methods=["POST"])
def toggle_user(user_id):
  require_admin()
  if user_id == g.current_user["id"]:
    abort(400, description="Vous ne pouvez pas désactiver votre propre compte.")

  db = get_db()
  cur = db.cursor()
  cur.execute("SELECT pg_advisory_xact_lock(73401219078124::bigint)")
  cur.execute(
      "SELECT role, active FROM users WHERE id = %s FOR UPDATE",
      (user_id,),
  )
  account = cur.fetchone()
  if account is None:
    cur.close()
    abort(404)
  if account["role"] == "admin" and account["active"]:
    cur.execute("SELECT COUNT(*) AS count FROM users WHERE role = 'admin' AND active = TRUE")
    if cur.fetchone()["count"] <= 1:
      db.rollback()
      cur.close()
      abort(400, description="Impossible de désactiver le dernier administrateur actif.")
  cur.execute("UPDATE users SET active = NOT active WHERE id = %s", (user_id,))
  cur.execute(
      "DELETE FROM password_reset_tokens WHERE user_id = %s",
      (user_id,),
  )
  db.commit()
  cur.close()
  flash("Le statut du compte a été modifié.", "success")
  return redirect(url_for("settings_view", section="users"))


@app.route("/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):
  require_admin()
  if user_id == g.current_user["id"]:
    abort(400, description="Vous ne pouvez pas supprimer votre propre compte.")

  db = get_db()
  cur = db.cursor()
  cur.execute("SELECT pg_advisory_xact_lock(73401219078124::bigint)")
  cur.execute(
      "SELECT username, role, active FROM users WHERE id = %s FOR UPDATE",
      (user_id,),
  )
  account = cur.fetchone()
  if account is None:
    cur.close()
    abort(404)
  if account["role"] == "admin" and account["active"]:
    cur.execute("SELECT COUNT(*) AS count FROM users WHERE role = 'admin' AND active = TRUE")
    if cur.fetchone()["count"] <= 1:
      db.rollback()
      cur.close()
      abort(400, description="Impossible de supprimer le dernier administrateur actif.")

  cur.execute(
      """
          UPDATE user_login_sessions
          SET user_id = NULL,
              logged_out_at = COALESCE(logged_out_at, CURRENT_TIMESTAMP)
          WHERE user_id = %s
      """,
      (user_id,),
  )
  cur.execute("DELETE FROM users WHERE id = %s", (user_id,))
  db.commit()
  cur.close()
  flash(f"Le compte « {account['username']} » a été supprimé.", "success")
  return redirect(url_for("settings_view", section="users"))


@app.route("/users/<int:user_id>/password", methods=["POST"])
def reset_user_password(user_id):
  require_admin()
  cur = get_db().cursor()
  cur.execute(
      "SELECT username, email FROM users WHERE id = %s",
      (user_id,),
  )
  account = cur.fetchone()
  cur.close()
  if account is None:
    abort(404)
  if not account["email"]:
    flash("Ajoutez d'abord une adresse e-mail à ce compte.", "error")
    return redirect(url_for("settings_view", section="users"))
  try:
    sent = issue_password_link(
        user_id, account["email"], account["username"], "Réinitialiser"
    )
  except (RuntimeError, OSError) as error:
    app.logger.warning(
        "Could not deliver an administrator-requested password email (%s): %s",
        type(error).__name__,
        error,
    )
    flash("L'e-mail n'a pas pu être envoyé. Vérifiez la configuration Brevo.", "error")
    return redirect(url_for("settings_view", section="users"))
  if sent:
    flash(f"Un lien de réinitialisation a été envoyé à {account['email']}.", "success")
  else:
    flash("Un lien a déjà été envoyé récemment. Veuillez patienter une minute.", "error")
  return redirect(url_for("settings_view", section="users"))


@app.route("/users/<int:user_id>/email", methods=["POST"])
def update_user_email(user_id):
  require_admin()
  email = request.form.get("email", "").strip().lower()
  if not is_valid_email_address(email):
    abort(400, description="Adresse e-mail invalide.")
  db = get_db()
  cur = db.cursor()
  try:
    cur.execute(
        """
            UPDATE users SET email = %s
            WHERE id = %s
            RETURNING username
        """,
        (email, user_id),
    )
  except psycopg.errors.UniqueViolation:
    db.rollback()
    cur.close()
    flash("Cette adresse e-mail est déjà associée à un autre compte.", "error")
    return redirect(url_for("settings_view", section="users"))
  account = cur.fetchone()
  if account is None:
    cur.close()
    abort(404)
  cur.execute(
      "DELETE FROM password_reset_tokens WHERE user_id = %s",
      (user_id,),
  )
  db.commit()
  cur.close()
  try:
    sent = issue_password_link(
        user_id, email, account["username"], "Créer ou réinitialiser"
    )
  except (RuntimeError, OSError) as error:
    app.logger.warning(
        "Could not deliver an updated-user password email (%s): %s",
        type(error).__name__,
        error,
    )
    flash(
        "L'adresse a été enregistrée, mais l'e-mail n'a pas pu être envoyé. "
        "Vérifiez la configuration Brevo puis réessayez.",
        "error",
    )
    return redirect(url_for("settings_view", section="users"))
  if sent:
    flash(f"L'adresse a été enregistrée et le lien envoyé à {email}.", "success")
  else:
    flash("L'adresse a été enregistrée. Un lien a déjà été envoyé récemment.", "error")
  return redirect(url_for("settings_view", section="users"))


@app.route("/account/password", methods=["POST"])
def change_own_password():
  current_password = request.form.get("current_password", "")
  password = request.form.get("password", "")
  confirmation = request.form.get("password_confirmation", "")
  cur = get_db().cursor()
  cur.execute(
      "SELECT password_hash FROM users WHERE id = %s AND active = TRUE",
      (g.current_user["id"],),
  )
  account = cur.fetchone()
  cur.close()
  if (
      account is None
      or not account["password_hash"]
      or not verify_password(account["password_hash"], current_password)
  ):
    flash("Le mot de passe actuel est incorrect.", "error")
  elif len(password) < 12:
    flash("Le nouveau mot de passe doit contenir au moins 12 caractères.", "error")
  elif password != confirmation:
    flash("Les deux nouveaux mots de passe ne correspondent pas.", "error")
  else:
    db = get_db()
    cur = db.cursor()
    cur.execute(
        "UPDATE users SET password_hash = %s WHERE id = %s",
        (hash_password(password), g.current_user["id"]),
    )
    cur.execute(
        "DELETE FROM password_reset_tokens WHERE user_id = %s",
        (g.current_user["id"],),
    )
    db.commit()
    cur.close()
    flash("Votre mot de passe a été modifié.", "success")
  return redirect(url_for("settings_view"))


@app.route("/add_location", methods=["POST"])
def add_location():
  db = get_db()
  cur = db.cursor()
  name = request.form.get("name", "").strip()
  if not name:
    abort(400, description="Le nom du lieu est obligatoire.")
  cur.execute(
      "INSERT INTO locations (name, site_id) VALUES (%s, %s)",
      (name, g.current_site["id"]),
  )
  db.commit()
  cur.close()
  return redirect(url_for("settings_view", section="locations"))


@app.route("/edit_location/<int:id>", methods=["POST"])
def edit_location(id):
  db = get_db()
  cur = db.cursor()
  name = request.form.get("name", "").strip()
  if not name:
    abort(400, description="Le nom du lieu est obligatoire.")
  cur.execute(
      "UPDATE locations SET name = %s WHERE id = %s AND site_id = %s",
      (name, id, g.current_site["id"]),
  )
  db.commit()
  cur.close()
  return redirect(url_for("settings_view", section="locations"))


@app.route("/delete_location/<int:id>", methods=["POST"])
def delete_location(id):
  db = get_db()
  cur = db.cursor()
  cur.execute(
      "DELETE FROM locations WHERE id = %s AND site_id = %s",
      (id, g.current_site["id"]),
  )
  db.commit()
  cur.close()
  return redirect(url_for("settings_view", section="locations"))


@app.route("/add_equipment", methods=["POST"])
def add_equipment():
  db = get_db()
  cur = db.cursor()
  name = request.form.get("name", "").strip()
  if not name:
    abort(400, description="Le nom de l'équipement est obligatoire.")
  location_id = optional_integer(request.form.get("location_id"), "location_id")
  validate_site_assignment(cur, "locations", location_id, "L’emplacement")
  cur.execute(
      "INSERT INTO equipment (name, location_id, site_id) VALUES (%s, %s, %s)",
      (name, location_id, g.current_site["id"]),
  )
  db.commit()
  cur.close()
  return redirect(url_for("settings_view", section="equipment"))


@app.route("/edit_equipment/<int:id>", methods=["POST"])
def edit_equipment(id):
  db = get_db()
  cur = db.cursor()
  name = request.form.get("name", "").strip()
  if not name:
    abort(400, description="Le nom de l'équipement est obligatoire.")
  location_id = optional_integer(request.form.get("location_id"), "location_id")
  validate_site_assignment(cur, "locations", location_id, "L’emplacement")
  cur.execute(
      "UPDATE equipment SET name = %s, location_id = %s WHERE id = %s AND site_id = %s",
      (name, location_id, id, g.current_site["id"]),
  )
  db.commit()
  cur.close()
  return redirect(url_for("settings_view", section="equipment"))


@app.route("/delete_equipment/<int:id>", methods=["POST"])
def delete_equipment(id):
  db = get_db()
  cur = db.cursor()
  cur.execute(
      "DELETE FROM equipment WHERE id = %s AND site_id = %s",
      (id, g.current_site["id"]),
  )
  db.commit()
  cur.close()
  return redirect(url_for("settings_view", section="equipment"))


@app.route("/add", methods=["POST"])
def add_article():
  db = get_db()
  cur = db.cursor()
  name = request.form.get("name", "").strip()
  if not name:
    abort(400, description="Le nom de l'article est obligatoire.")
  reference = request.form.get("reference")
  quantity = form_integer("quantity", default=1, minimum=0)
  min_threshold = form_integer("min_threshold", default=2, minimum=0)
  price = form_price()
  is_estimated_price = 1 if "is_estimated_price" in request.form else 0
  supplier = request.form.get("supplier")
  invoice_number = request.form.get("invoice_number")
  entry_date = request.form.get("entry_date") or datetime.date.today()
  if isinstance(entry_date, str):
    try:
      entry_date = datetime.date.fromisoformat(entry_date)
    except ValueError:
      abort(400, description="La date d'entrée est invalide.")
  location_id = optional_integer(request.form.get("location_id"), "location_id")
  equipment_id = optional_integer(request.form.get("equipment_id"), "equipment_id")
  validate_site_assignment(cur, "locations", location_id, "L’emplacement")
  validate_site_assignment(cur, "equipment", equipment_id, "L’équipement")
  reason = f"Entrée - Fournisseur: {supplier or 'N/C'} | Facture: {invoice_number or 'N/C'}"

  filename = save_uploaded_image(request.files.get("photo"))

  cur.execute(
      """
        INSERT INTO articles (name, reference, quantity, min_threshold, price, is_estimated_price, supplier, invoice_number, entry_date, location_id, equipment_id, image_filename, site_id) 
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
    """,
      (
          name,
          reference,
          quantity,
          min_threshold,
          price,
          is_estimated_price,
          supplier,
          invoice_number,
          entry_date,
          location_id,
          equipment_id,
          filename,
          g.current_site["id"],
      ),
  )
  article_id = cur.fetchone()["id"]

  cur.execute(
      """
        INSERT INTO movements
            (article_id, performed_by_user_id, type, quantity, unit_price, unit_price_estimated,
             supplier, invoice_number, reason, date)
        VALUES (%s, %s, 'ENTREE', %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
    """,
      (
          article_id, g.current_user["id"], quantity, price, bool(is_estimated_price),
          supplier, invoice_number, reason,
      ),
  )
  db.commit()
  cur.close()
  return redirect(url_for("edit_article", id=article_id, created=1))


@app.route("/movement_entry", methods=["POST"])
def movement_entry():
  db = get_db()
  cur = db.cursor()
  article_id = form_integer("article_id", minimum=1)
  qty = form_integer("qty", minimum=1)
  price = form_price()
  supplier = request.form.get("supplier", "").strip() or None
  invoice_number = request.form.get("invoice_number", "").strip() or None
  reason = "Réapprovisionnement"

  cur.execute(
      """
          UPDATE articles
          SET quantity = quantity + %s,
              price = %s,
              is_estimated_price = 0,
              supplier = COALESCE(%s, supplier),
              invoice_number = %s
          WHERE id = %s AND site_id = %s AND archived_at IS NULL
          RETURNING id
      """,
      (qty, price, supplier, invoice_number, article_id, g.current_site["id"]),
  )
  article = cur.fetchone()
  if article is None:
    db.rollback()
    cur.close()
    abort(404, description="Article introuvable.")
  cur.execute(
      """
          INSERT INTO movements
              (article_id, performed_by_user_id, type, quantity, unit_price, unit_price_estimated,
               supplier, invoice_number, reason, date)
          VALUES (%s, %s, 'ENTREE', %s, %s, FALSE, %s, %s, %s, CURRENT_TIMESTAMP)
      """,
      (article_id, g.current_user["id"], qty, price, supplier, invoice_number, reason),
  )
  db.commit()
  cur.close()
  return redirect(url_for("entry_form", article_id=article_id, mode="choose"))


@app.route("/movement_exit", methods=["POST"])
def movement_exit():
  db = get_db()
  cur = db.cursor()
  article_id = form_integer("article_id", minimum=1)
  qty = form_integer("qty", minimum=1)
  reason = request.form.get("reason", "").strip()
  if not reason:
    abort(400, description="Le motif de sortie est obligatoire.")

  cur.execute(
      """
          UPDATE articles SET quantity = quantity - %s
          WHERE id = %s AND site_id = %s AND archived_at IS NULL AND quantity >= %s
          RETURNING id, price, is_estimated_price
      """,
      (qty, article_id, g.current_site["id"], qty),
  )
  article = cur.fetchone()
  if article is None:
    db.rollback()
    abort(400, description="Article inexistant ou stock insuffisant.")
  cur.execute(
      """
          INSERT INTO movements
              (article_id, performed_by_user_id, type, quantity, unit_price,
               unit_price_estimated, reason, date)
          VALUES (%s, %s, 'SORTIE', %s, %s, %s, %s, CURRENT_TIMESTAMP)
      """,
      (
          article_id,
          g.current_user["id"],
          qty,
          article["price"] or 0.0,
          bool(article["is_estimated_price"]),
          reason,
      ),
  )
  db.commit()
  cur.close()

  return redirect(url_for("stock_view"))


@app.route("/update/<int:id>", methods=["POST"])
def update_quantity(id):
  db = get_db()
  cur = db.cursor()
  action = request.form.get("action")
  if action not in {"plus", "minus"}:
    abort(400, description="Action de mise à jour invalide.")
  cur.execute(
      "SELECT quantity, price, is_estimated_price FROM articles WHERE id = %s AND site_id = %s AND archived_at IS NULL FOR UPDATE",
      (id, g.current_site["id"]),
  )
  item = cur.fetchone()
  if item is None:
    abort(404)
  current_qty = item["quantity"]
  if action == "minus" and current_qty == 0:
    abort(400, description="Le stock est déjà à zéro.")
  delta = 1 if action == "plus" else -1
  cur.execute(
      "UPDATE articles SET quantity = quantity + %s WHERE id = %s AND site_id = %s AND archived_at IS NULL",
      (delta, id, g.current_site["id"]),
  )
  cur.execute(
      """
          INSERT INTO movements
              (article_id, performed_by_user_id, type, quantity, unit_price,
               unit_price_estimated, reason, date)
          VALUES (%s, %s, %s, 1, %s, %s, %s, CURRENT_TIMESTAMP)
      """,
      (
          id,
          g.current_user["id"],
          "ENTREE" if delta > 0 else "SORTIE",
          item["price"] or 0.0,
          bool(item["is_estimated_price"]),
          "Ajustement manuel du stock",
      ),
  )
  db.commit()
  cur.close()
  return redirect(url_for("stock_view"))


@app.route("/archive/<int:id>", methods=["POST"])
def archive_article(id):
  db = get_db()
  cur = db.cursor()
  cur.execute(
      """
          SELECT name, quantity, archived_at
          FROM articles
          WHERE id = %s AND site_id = %s
          FOR UPDATE
      """,
      (id, g.current_site["id"]),
  )
  article = cur.fetchone()
  if article is None:
    cur.close()
    abort(404)
  if article["archived_at"] is not None:
    db.rollback()
    cur.close()
    flash(f"« {article['name']} » est déjà archivé.", "error")
    return redirect(url_for("stock_view", stock_status="archived"))
  if article["quantity"] != 0:
    db.rollback()
    cur.close()
    flash(
        f"« {article['name']} » doit avoir un stock nul avant de pouvoir être archivé.",
        "error",
    )
    return redirect(url_for("stock_view"))

  cur.execute(
      """
          UPDATE articles
          SET archived_at = CURRENT_TIMESTAMP
          WHERE id = %s AND site_id = %s AND archived_at IS NULL
      """,
      (id, g.current_site["id"]),
  )
  db.commit()
  cur.close()
  flash(
      f"« {article['name']} » est archivé. Son historique est conservé.",
      "success",
  )
  return redirect(url_for("stock_view", stock_status="archived"))


@app.route("/reactivate/<int:id>", methods=["POST"])
def reactivate_article(id):
  db = get_db()
  cur = db.cursor()
  cur.execute(
      """
          UPDATE articles
          SET archived_at = NULL
          WHERE id = %s AND site_id = %s AND archived_at IS NOT NULL
          RETURNING name
      """,
      (id, g.current_site["id"]),
  )
  article = cur.fetchone()
  if article is None:
    cur.close()
    abort(404)
  db.commit()
  cur.close()
  flash(f"« {article['name']} » est de nouveau suivi dans le stock.", "success")
  return redirect(url_for("stock_view"))


@app.route("/article/<int:id>/relocate", methods=["POST"])
def article_relocate(id):
  operation = request.form.get("operation")
  if operation not in {"copy", "transfer"}:
    abort(400, description="Action de copie ou de déplacement invalide.")

  db = get_db()
  cur = db.cursor()
  cur.execute(
      """
          SELECT a.id, a.site_id, a.name, a.reference, a.quantity, a.price,
                 a.is_estimated_price, a.min_threshold, a.supplier,
                 a.invoice_number, a.entry_date, a.image_filename,
                 a.location_id, a.equipment_id,
                 COALESCE(a.location_id, source_equipment.location_id)
                     AS effective_location_id,
                 COALESCE(source_location.name, equipment_location.name)
                     AS source_location_name
          FROM articles a
          LEFT JOIN equipment source_equipment
              ON source_equipment.id = a.equipment_id
          LEFT JOIN locations source_location ON source_location.id = a.location_id
          LEFT JOIN locations equipment_location
              ON equipment_location.id = source_equipment.location_id
          WHERE a.id = %s AND a.site_id = %s AND a.archived_at IS NULL
          FOR UPDATE OF a
      """,
      (id, g.current_site["id"]),
  )
  source = cur.fetchone()
  if source is None:
    cur.close()
    abort(404, description="Article source introuvable.")

  target_site_id = form_integer("target_site_id", minimum=1)
  target_location_id = optional_integer(
      request.form.get("target_location_id"), "target_location_id"
  )
  if operation == "transfer":
    quantity = form_integer("quantity", minimum=1)
    if quantity > source["quantity"]:
      db.rollback()
      cur.close()
      abort(400, description="La quantité à déplacer dépasse le stock disponible.")
  else:
    quantity = 0

  cur.execute(
      "SELECT id, name FROM sites WHERE id = %s FOR UPDATE",
      (target_site_id,),
  )
  target_site = cur.fetchone()
  if target_site is None:
    db.rollback()
    cur.close()
    abort(400, description="Le site de destination n’existe pas.")

  if target_location_id is not None:
    cur.execute(
        "SELECT id, name FROM locations WHERE id = %s AND site_id = %s",
        (target_location_id, target_site_id),
    )
    target_location = cur.fetchone()
    if target_location is None:
      db.rollback()
      cur.close()
      abort(400, description="Le lieu de destination doit appartenir au site choisi.")
    target_location_name = target_location["name"]
  else:
    target_location_name = "Non assigné"

  if (
      operation == "transfer"
      and source["site_id"] == target_site_id
      and source["effective_location_id"] == target_location_id
  ):
    db.rollback()
    cur.close()
    abort(400, description="L’article se trouve déjà dans ce lieu.")

  cur.execute(
      """
          SELECT a.id
          FROM articles a
          LEFT JOIN equipment e ON e.id = a.equipment_id
          WHERE a.site_id = %s
            AND a.archived_at IS NULL
            AND LOWER(a.name) = LOWER(%s)
            AND a.reference IS NOT DISTINCT FROM %s
            AND COALESCE(a.location_id, e.location_id)
                IS NOT DISTINCT FROM %s
          ORDER BY a.id
          LIMIT 1
          FOR UPDATE OF a
      """,
      (
          target_site_id, source["name"], source["reference"],
          target_location_id,
      ),
  )
  destination = cur.fetchone()

  if operation == "copy":
    if destination:
      db.rollback()
      cur.close()
      session["active_site_id"] = target_site_id
      flash("Une fiche identique existe déjà à cet emplacement ; aucun doublon n’a été créé.", "success")
      return redirect(url_for("edit_article", id=destination["id"]))
    cur.execute(
        """
            INSERT INTO articles
                (name, reference, quantity, price, is_estimated_price,
                 min_threshold, supplier, invoice_number, entry_date,
                 location_id, equipment_id, image_filename, site_id)
            VALUES (%s, %s, 0, %s, %s, %s, %s, %s, %s, %s, NULL, %s, %s)
            RETURNING id
        """,
        (
            source["name"], source["reference"], source["price"],
            source["is_estimated_price"], source["min_threshold"],
            source["supplier"], source["invoice_number"], source["entry_date"],
            target_location_id, source["image_filename"], target_site_id,
        ),
    )
    destination_article_id = cur.fetchone()["id"]
    db.commit()
    cur.close()
    session["active_site_id"] = target_site_id
    flash("Fiche copiée. Le stock de la nouvelle fiche est à zéro.", "success")
    return redirect(url_for("edit_article", id=destination_article_id))

  destination_site_name = target_site["name"]
  source_location_name = source["source_location_name"] or "Non assigné"
  source_site_name = g.current_site["name"]
  if destination:
    destination_article_id = destination["id"]
    cur.execute(
        "UPDATE articles SET quantity = quantity + %s WHERE id = %s",
        (quantity, destination_article_id),
    )
  else:
    cur.execute(
        """
            INSERT INTO articles
                (name, reference, quantity, price, is_estimated_price,
                 min_threshold, supplier, invoice_number, entry_date,
                 location_id, equipment_id, image_filename, site_id)
            VALUES (%s, %s, 0, %s, %s, %s, %s, %s, %s, %s, NULL, %s, %s)
            RETURNING id
        """,
        (
            source["name"], source["reference"], source["price"],
            source["is_estimated_price"], source["min_threshold"],
            source["supplier"], source["invoice_number"], source["entry_date"],
            target_location_id, source["image_filename"], target_site_id,
        ),
    )
    destination_article_id = cur.fetchone()["id"]
    cur.execute(
        "UPDATE articles SET quantity = quantity + %s WHERE id = %s",
        (quantity, destination_article_id),
    )

  cur.execute(
      "UPDATE articles SET quantity = quantity - %s WHERE id = %s",
      (quantity, id),
  )
  cur.execute(
      """
          INSERT INTO movements
              (article_id, performed_by_user_id, type, quantity, unit_price,
               unit_price_estimated, reason, date)
          VALUES (%s, %s, 'SORTIE', %s, %s, %s, %s, CURRENT_TIMESTAMP)
      """,
      (
          id, g.current_user["id"], quantity, source["price"] or 0.0,
          bool(source["is_estimated_price"]),
          f"Transfert vers {destination_site_name} · {target_location_name}",
      ),
  )
  cur.execute(
      """
          INSERT INTO movements
              (article_id, performed_by_user_id, type, quantity, unit_price,
               unit_price_estimated, reason, date)
          VALUES (%s, %s, 'ENTREE', %s, %s, %s, %s, CURRENT_TIMESTAMP)
      """,
      (
          destination_article_id, g.current_user["id"], quantity,
          source["price"] or 0.0, bool(source["is_estimated_price"]),
          f"Transfert depuis {source_site_name} · {source_location_name}",
      ),
  )
  db.commit()
  cur.close()
  session["active_site_id"] = target_site_id
  flash(
      f"{quantity} unité(s) transférée(s) vers {destination_site_name} · {target_location_name}.",
      "success",
  )
  return redirect(url_for("edit_article", id=destination_article_id))


@app.route("/delete/<int:id>", methods=["POST"])
def delete_article(id):
  db = get_db()
  cur = db.cursor()
  cur.execute(
      "DELETE FROM articles WHERE id = %s AND site_id = %s",
      (id, g.current_site["id"]),
  )
  db.commit()
  cur.close()
  return redirect(url_for("stock_view"))


if __name__ == "__main__":
  app.run(host="0.0.0.0", port=10000, debug=False)
