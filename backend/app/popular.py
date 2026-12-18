"""Well-known package names, used to spot look-alike names (typosquatting)."""

PYPI = """
requests urllib3 boto3 botocore setuptools certifi idna charset-normalizer typing-extensions
python-dateutil packaging numpy pandas pyyaml six pip wheel cryptography attrs click jinja2
markupsafe pydantic pytz protobuf awscli fsspec platformdirs jmespath rsa pyasn1 colorama
importlib-metadata zipp tomli virtualenv filelock pyjwt cffi pycparser sqlalchemy psutil
pyparsing google-api-core googleapis-common-protos grpcio pillow scipy wrapt tqdm pygments
decorator aiohttp yarl multidict frozenlist async-timeout pluggy pytest coverage iniconfig
exceptiongroup scikit-learn matplotlib flask werkzeug itsdangerous django djangorestframework
fastapi starlette uvicorn httpx httpcore anyio sniffio h11 requests-oauthlib oauthlib
beautifulsoup4 soupsieve lxml openpyxl pyarrow tensorflow torch keras transformers tokenizers
huggingface-hub openai anthropic langchain celery redis kombu psycopg2 psycopg2-binary pymysql
pymongo paramiko bcrypt pynacl docker kubernetes selenium playwright scrapy black isort flake8
mypy pylint ruff tox poetry rich typer tabulate python-dotenv gunicorn alembic marshmallow
pyopenssl websockets websocket-client tornado gevent greenlet nltk spacy opencv-python seaborn
plotly sympy networkx jupyter notebook ipython ipykernel traitlets tzdata regex simplejson
ujson orjson msgpack toml tomlkit pexpect ptyprocess termcolor colorlog loguru sentry-sdk
stripe twilio telethon python-telegram-bot discord.py web3 eth-account pycryptodome passlib
""".split()

NPM = """
react react-dom lodash express axios chalk commander debug typescript webpack vite next vue
angular svelte jquery moment dayjs date-fns uuid underscore async bluebird request node-fetch
cross-fetch got superagent body-parser cors dotenv mongoose mongodb mysql mysql2 pg redis
ioredis sequelize prisma typeorm knex jsonwebtoken bcrypt bcryptjs passport helmet morgan
multer socket.io ws nodemon pm2 eslint prettier babel-core jest mocha chai sinon vitest
cypress playwright puppeteer cheerio jsdom rxjs redux zustand mobx react-router
react-router-dom react-redux styled-components tailwindcss postcss autoprefixer sass less
rollup esbuild parcel gulp grunt yargs minimist inquirer ora glob rimraf mkdirp fs-extra
semver colors classnames prop-types core-js tslib zod joi yup ajv validator qs form-data
cookie-parser express-session nodemailer sharp jimp three d3 chart.js electron discord.js
telegraf web3 ethers hardhat truffle openai langchain graphql apollo-server nanoid shortid
cross-env concurrently husky lint-staged ts-node tsx turbo lerna nx pnpm yarn npm
event-stream ua-parser-js coa rc left-pad is-odd is-even
""".split()


def _normalise(name: str) -> str:
    return name.lower().replace("_", "").replace("-", "").replace(".", "")


def _edit_distance(a: str, b: str) -> int:
    """Edit distance where swapping two neighbouring letters counts as one edit."""
    if abs(len(a) - len(b)) > 2:
        return 3
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cost = min(cost, prev2[j - 2] + 1)
            cur.append(cost)
        prev2, prev = prev, cur
    return prev[-1]


def lookalike_of(ecosystem: str, name: str) -> str | None:
    """Return the popular package this name closely resembles, if any."""
    popular = PYPI if ecosystem == "pypi" else NPM
    bare = name.lower().split("/")[-1]
    if bare in popular or name.lower() in popular:
        return None
    norm = _normalise(bare)
    for candidate in popular:
        cand_norm = _normalise(candidate)
        if norm == cand_norm:  # same letters, different punctuation
            return candidate
        if len(cand_norm) >= 5 and _edit_distance(norm, cand_norm) == 1:
            return candidate
    return None
