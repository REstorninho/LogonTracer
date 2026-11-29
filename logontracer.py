#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# LICENSE
# https://github.com/JPCERTCC/LogonTracer/blob/master/LICENSE.txt
#

import os
import re
import sys
import copy
import asyncio
import argparse
import datetime
import calendar
import secrets
import threading
from functools import wraps
from logging import getLogger
from logging.config import dictConfig

# Lazy import flags - check availability without importing heavy modules
has_lxml = False
has_evtx = False
has_neo4j = False
has_numpy = False
has_changefinder = False
has_flask = False
has_pandas = False
has_hmmlearn = False
has_sklearn = False
has_es = False
has_pyyaml = False
has_flask_login = False
has_flask_sqlalchemy = False
has_flask_wtf = False
has_flask_limiter = False
has_git = False
has_sigma = False


def utc_now():
    """Return a timezone-aware UTC datetime."""
    return datetime.datetime.now(datetime.timezone.utc)


def utc_now_naive():
    """Return a naive UTC datetime for legacy database fields."""
    return utc_now().replace(tzinfo=None)

# Check availability of optional modules
try:
    import importlib.util
    has_lxml = importlib.util.find_spec("lxml") is not None
    has_evtx = importlib.util.find_spec("evtx") is not None
    has_neo4j = importlib.util.find_spec("neo4j") is not None
    has_numpy = importlib.util.find_spec("numpy") is not None
    has_changefinder = importlib.util.find_spec("changefinder") is not None
    has_flask = importlib.util.find_spec("flask") is not None
    has_pandas = importlib.util.find_spec("pandas") is not None
    has_hmmlearn = importlib.util.find_spec("hmmlearn") is not None
    has_sklearn = importlib.util.find_spec("joblib") is not None
    has_es = importlib.util.find_spec("elasticsearch") is not None
    has_pyyaml = importlib.util.find_spec("yaml") is not None
    has_flask_login = importlib.util.find_spec("flask_login") is not None
    has_flask_sqlalchemy = importlib.util.find_spec("flask_sqlalchemy") is not None
    has_flask_wtf = importlib.util.find_spec("flask_wtf") is not None
    has_flask_limiter = importlib.util.find_spec("flask_limiter") is not None
    has_git = importlib.util.find_spec("git") is not None
    has_sigma = importlib.util.find_spec("sigma") is not None
except:
    # Fallback to try/except import if importlib.util is not available
    try:
        from lxml import etree
        has_lxml = True
    except ImportError:
        pass
    
    try:
        from evtx import PyEvtxParser
        has_evtx = True
    except ImportError:
        pass
    
    try:
        from neo4j import GraphDatabase
        has_neo4j = True
    except ImportError:
        pass
    
    try:
        import numpy as np
        has_numpy = True
    except ImportError:
        pass
    
    try:
        import changefinder
        has_changefinder = True
    except ImportError:
        pass
    
    try:
        from flask import Flask
        has_flask = True
    except ImportError:
        pass
    
    try:
        import pandas as pd
        has_pandas = True
    except ImportError:
        pass
    
    try:
        from hmmlearn import hmm
        has_hmmlearn = True
    except ImportError:
        pass
    
    try:
        import joblib
        has_sklearn = True
    except ImportError:
        pass
    
    try:
        from elasticsearch import Elasticsearch
        has_es = True
    except ImportError:
        pass
    
    try:
        import yaml
        has_pyyaml = True
    except ImportError:
        pass
    
    try:
        from flask_login import UserMixin
        has_flask_login = True
    except ImportError:
        pass
    
    try:
        from flask_sqlalchemy import SQLAlchemy
        has_flask_sqlalchemy = True
    except ImportError:
        pass
    
    try:
        from flask_wtf import FlaskForm
        has_flask_wtf = True
    except ImportError:
        pass

    try:
        from flask_limiter import Limiter
        has_flask_limiter = True
    except ImportError:
        pass

    try:
        import git
        has_git = True
    except ImportError:
        pass
    
    try:
        from sigma.rule import SigmaRule
        from sigma.collection import SigmaCollection
        from sigma.conditions import ConditionItem, ConditionAND, ConditionOR, ConditionNOT, ConditionFieldEqualsValueExpression
        has_sigma = True
    except ImportError:
        pass

def ensure_neo4j_imported():
    """Ensure Neo4j modules are imported (lazy loading for web UI)"""
    global GraphDatabase, ClientError, ServiceUnavailable, AuthError, ConfigurationError
    if has_flask and GraphDatabase is None:
        from neo4j import GraphDatabase as _GraphDatabase
        from neo4j.exceptions import ClientError as _ClientError
        from neo4j.exceptions import ServiceUnavailable as _ServiceUnavailable
        from neo4j.exceptions import AuthError as _AuthError
        from neo4j.exceptions import ConfigurationError as _ConfigurationError
        GraphDatabase = _GraphDatabase
        ClientError = _ClientError
        ServiceUnavailable = _ServiceUnavailable
        AuthError = _AuthError
        ConfigurationError = _ConfigurationError

# Decorator to ensure Neo4j is imported before route execution
def with_neo4j(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        ensure_neo4j_imported()
        return f(*args, **kwargs)
    return decorated_function

sys.modules.setdefault('logontracer', sys.modules[__name__])

# Check Event Id
EVENT_ID = [4624, 4625, 4662, 4768, 4769, 4776, 4672, 4720, 4726, 4728, 4729, 4732, 4733, 4756, 4757, 4719, 5137, 5141,
            # rule-based detections (detection.py)
            4648, 4697, 4724, 4738, 4740, 4742, 4771, 5136]

# Events drawn as (IP)-[Event]->(User) edges in the graph
LOGON_EVENT_IDS = [4624, 4625, 4768, 4769, 4776]

# EVTX Header
EVTX_HEADER = b"\x45\x6C\x66\x46\x69\x6C\x65\x00"

# String Check list
UCHECK = r"[%*+=\[\]\\/|;:\"<>?,&]"
HCHECK = r"[*\\/|:\"<>?&]"

# Username allowed characters: letters, digits, underscore, hyphen only
USERNAME_PATTERN = re.compile(r'^[a-zA-Z0-9_-]+$')

# Neo4j identifier pattern: only alphanumeric and underscore (for database names, usernames, roles)
NEO4J_IDENTIFIER_PATTERN = re.compile(r'^[a-zA-Z0-9_]+$')

# IPv4 regex
IPv4_PATTERN = re.compile(r"\A\d+\.\d+\.\d+\.\d+\Z", re.DOTALL)

# IPv6 regex
IPv6_PATTERN = re.compile(r"\A(::(([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(:([0-9a-f]|[1-9a-f][0-9a-f]{1,3})){0,5})?|([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(::(([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(:([0-9a-f]|[1-9a-f][0-9a-f]{1,3})){0,4})?|:([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(::(([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(:([0-9a-f]|[1-9a-f][0-9a-f]{1,3})){0,3})?|:([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(::(([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(:([0-9a-f]|[1-9a-f][0-9a-f]{1,3})){0,2})?|:([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(::(([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(:([0-9a-f]|[1-9a-f][0-9a-f]{1,3}))?)?|:([0-9a-f]|[1-9a-f][0-9a-f]{1,3})(::([0-9a-f]|[1-9a-f][0-9a-f]{1,3})?|(:([0-9a-f]|[1-9a-f][0-9a-f]{1,3})){3}))))))\Z", re.DOTALL)

# Allowed character patterns (whitelist approach)
ALLOWED_FILENAME_PATTERN = re.compile(r'^[a-zA-Z0-9_\-. ]+$')  # alphanumeric, underscore, dash, dot, space
ALLOWED_PATH_PATTERN = re.compile(r'^[a-zA-Z0-9_\-./]+$')  # alphanumeric, underscore, dash, dot, slash
ALLOWED_EVTX_FILENAME_PATTERN = re.compile(r'^[a-zA-Z0-9_\-. ]+\.evtx$', re.IGNORECASE)  # EVTX files only

# LogonTracer folder path
FPATH = os.path.dirname(os.path.abspath(__file__))

# CategoryId
CATEGORY_IDs = {
    "%%8280": "Account_Logon",
    "%%8270": "Account_Management",
    "%%8276": "Detailed_Tracking",
    "%%8279": "DS_Access",
    "%%8273": "Logon/Logoff",
    "%%8274": "Object_Access",
    "%%8277": "Policy_Change",
    "%%8275": "Privilege_Use",
    "%%8272": "System"}

# Auditing Constants
AUDITING_CONSTANTS = {
    "{0cce9210-69ae-11d9-bed3-505054503030}": "SecurityStateChange",
    "{0cce9211-69ae-11d9-bed3-505054503030}": "SecuritySubsystemExtension",
    "{0cce9212-69ae-11d9-bed3-505054503030}": "Integrity",
    "{0cce9213-69ae-11d9-bed3-505054503030}": "IPSecDriverEvents",
    "{0cce9214-69ae-11d9-bed3-505054503030}": "Others",
    "{0cce9215-69ae-11d9-bed3-505054503030}": "Logon",
    "{0cce9216-69ae-11d9-bed3-505054503030}": "Logoff",
    "{0cce9217-69ae-11d9-bed3-505054503030}": "AccountLockout",
    "{0cce9218-69ae-11d9-bed3-505054503030}": "IPSecMainMode",
    "{0cce9219-69ae-11d9-bed3-505054503030}": "IPSecQuickMode",
    "{0cce921a-69ae-11d9-bed3-505054503030}": "IPSecUserMode",
    "{0cce921b-69ae-11d9-bed3-505054503030}": "SpecialLogon",
    "{0cce921c-69ae-11d9-bed3-505054503030}": "Others",
    "{0cce921d-69ae-11d9-bed3-505054503030}": "FileSystem",
    "{0cce921e-69ae-11d9-bed3-505054503030}": "Registry",
    "{0cce921f-69ae-11d9-bed3-505054503030}": "Kernel",
    "{0cce9220-69ae-11d9-bed3-505054503030}": "Sam",
    "{0cce9221-69ae-11d9-bed3-505054503030}": "CertificationServices",
    "{0cce9222-69ae-11d9-bed3-505054503030}": "ApplicationGenerated",
    "{0cce9223-69ae-11d9-bed3-505054503030}": "Handle",
    "{0cce9224-69ae-11d9-bed3-505054503030}": "Share",
    "{0cce9225-69ae-11d9-bed3-505054503030}": "FirewallPacketDrops",
    "{0cce9226-69ae-11d9-bed3-505054503030}": "FirewallConnection",
    "{0cce9227-69ae-11d9-bed3-505054503030}": "Other",
    "{0cce9228-69ae-11d9-bed3-505054503030}": "Sensitive",
    "{0cce9229-69ae-11d9-bed3-505054503030}": "NonSensitive",
    "{0cce922a-69ae-11d9-bed3-505054503030}": "Others",
    "{0cce922b-69ae-11d9-bed3-505054503030}": "ProcessCreation",
    "{0cce922c-69ae-11d9-bed3-505054503030}": "ProcessTermination",
    "{0cce922d-69ae-11d9-bed3-505054503030}": "DpapiActivity",
    "{0cce922e-69ae-11d9-bed3-505054503030}": "RpcCall",
    "{0cce922f-69ae-11d9-bed3-505054503030}": "AuditPolicy",
    "{0cce9230-69ae-11d9-bed3-505054503030}": "AuthenticationPolicy",
    "{0cce9231-69ae-11d9-bed3-505054503030}": "AuthorizationPolicy",
    "{0cce9232-69ae-11d9-bed3-505054503030}": "MpsscvRulePolicy",
    "{0cce9233-69ae-11d9-bed3-505054503030}": "WfpIPSecPolicy",
    "{0cce9234-69ae-11d9-bed3-505054503030}": "Others",
    "{0cce9235-69ae-11d9-bed3-505054503030}": "UserAccount",
    "{0cce9236-69ae-11d9-bed3-505054503030}": "ComputerAccount",
    "{0cce9237-69ae-11d9-bed3-505054503030}": "SecurityGroup",
    "{0cce9238-69ae-11d9-bed3-505054503030}": "DistributionGroup",
    "{0cce9239-69ae-11d9-bed3-505054503030}": "ApplicationGroup",
    "{0cce923a-69ae-11d9-bed3-505054503030}": "Others",
    "{0cce923b-69ae-11d9-bed3-505054503030}": "DSAccess",
    "{0cce923c-69ae-11d9-bed3-505054503030}": "AdAuditChanges",
    "{0cce923d-69ae-11d9-bed3-505054503030}": "Replication",
    "{0cce923e-69ae-11d9-bed3-505054503030}": "DetailedReplication",
    "{0cce923f-69ae-11d9-bed3-505054503030}": "CredentialValidation",
    "{0cce9240-69ae-11d9-bed3-505054503030}": "Kerberos",
    "{0cce9241-69ae-11d9-bed3-505054503030}": "Others",
    "{0cce9242-69ae-11d9-bed3-505054503030}": "KerbCredentialValidation",
    "{0cce9243-69ae-11d9-bed3-505054503030}": "NPS"}

# Kerberos Ticket Encryption Types conversion table
# Based on Microsoft documentation: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768
TICKET_ENCRYPTION_TYPES = {
    # Hex formats (lowercase with 0x)
    "0x1": "DES-CBC-CRC",
    "0x3": "DES-CBC-MD5", 
    "0x11": "AES128-CTS-HMAC-SHA1-96",
    "0x12": "AES256-CTS-HMAC-SHA1-96",
    "0x17": "RC4-HMAC",
    "0x18": "RC4-HMAC-EXP",
    "0xffffffff": "-",
}

# Load logging config
import yaml
with open(FPATH + "/config/logging.yml", 'r') as logging_open:
    logging_data = yaml.safe_load(logging_open)

for _handler in logging_data.get("handlers", {}).values():
    if "filename" in _handler and not os.path.isabs(_handler["filename"]):
        _handler["filename"] = os.path.join(FPATH, _handler["filename"])
        os.makedirs(os.path.dirname(_handler["filename"]), exist_ok=True)
dictConfig(logging_data)
logger = getLogger("agent_logger")

# Flask instance
if not has_flask:
    # Logger already initialized above
    logger.error("[!] Flask must be installed for this script.")
    sys.exit(1)
else:
    # Import Flask modules at startup (Flask itself is lightweight)
    from flask import Flask, render_template, request, redirect, session, jsonify, flash, url_for, abort
    from flask_login import UserMixin, LoginManager, login_user, logout_user, current_user
    from markupsafe import Markup, escape
    from flask_sqlalchemy import SQLAlchemy
    from flask_wtf import FlaskForm
    from wtforms import StringField, PasswordField, BooleanField, TextAreaField, SelectField, IntegerField, FloatField
    from wtforms.validators import DataRequired, Length, EqualTo, Optional, ValidationError, Regexp
    from flask_wtf.csrf import CSRFProtect, generate_csrf
    if has_flask_limiter:
        from flask_limiter import Limiter
        from flask_limiter.util import get_remote_address

    # Import common modules needed by web interface
    import csv
    import json
    import glob
    import pickle
    import shutil
    import subprocess
    import asyncio
    from ssl import create_default_context
    
    # Neo4j will be imported lazily in functions that need it
    # This keeps startup time fast for CLI operations
    GraphDatabase = None
    ClientError = None
    ServiceUnavailable = None
    AuthError = None
    ConfigurationError = None
    
    # Explicit instance folder (holds data.db): when the code lives under sys.prefix
    # (/usr/local/src in the Docker image), Flask's default is /usr/local/var/...,
    # which the unprivileged container user cannot create, and startup failed.
    # <LogonTracer>/instance is the folder Flask already used for a git checkout.
    app = Flask(__name__, instance_path=os.path.join(FPATH, "instance"))

parser = argparse.ArgumentParser(description="Visualizing and analyzing active directory Windows logon event logs.")
parser.add_argument("-r", "--run", action="store_true", default=False,
                    help="Start web application.")
parser.add_argument("-o", "--port", dest="port", action="store", type=int, metavar="PORT",
                    help="Port number to be started web application. (default: 8080).")
parser.add_argument("--host", dest="host", action="store", type=str, metavar="HOST",
                    help="Host address to bind the web application. (default: 0.0.0.0).")
parser.add_argument("-e", "--evtx", dest="evtx", nargs="*", action="store", type=str, metavar="EVTX",
                    help="Import to the AD EVTX file. (multiple files OK)")
parser.add_argument("-x", "--xml", dest="xmls", nargs="*", action="store", type=str, metavar="XML",
                    help="Import to the XML file for event log. (multiple files OK)")
parser.add_argument("-s", "--server", dest="server", action="store", type=str, metavar="SERVER",
                    help="Neo4j server. (default: localhost)")
parser.add_argument("-u", "--user", dest="user", action="store", type=str, metavar="USERNAME",
                    help="Neo4j account name. (default: neo4j)")
parser.add_argument("-p", "--password", dest="password", action="store", type=str, metavar="PASSWORD",
                    help="Neo4j password. (default: password).")
parser.add_argument("--wsport", dest="wsport", action="store", type=str, metavar="PORT",
                    help="Neo4j websocket port number.  (default: 7687).")
parser.add_argument("-l", "--learn", action="store_true", default=False,
                    help="Machine learning event logs using Hidden Markov Model.")
parser.add_argument("--sigma", action="store_true", default=False,
                    help="Scan using Sigma rule. (default: False)")
parser.add_argument("--sigma-only", dest="sigma_only", action="store_true", default=False,
                    help="Sigma scan only mode. Scan EVTX file with Sigma rules without Neo4j processing. (default: False)")
parser.add_argument("--sigma-rules", dest="sigma_rules_path", action="store", type=str, metavar="PATH",
                    help="Path to Sigma rules folder. (default: sigma)")
parser.add_argument("--es-server", dest="esserver", action="store", type=str, metavar="ESSERVER",
                    help="Elastic Search server address. (default: localhost:9200)")
parser.add_argument("--es-index", dest="esindex", action="store", type=str, metavar="ESINDEX",
                    help="Elastic Search index to search. (default: winlogbeat-*)")
parser.add_argument("--es-prefix", dest="esprefix", action="store", type=str, metavar="ESPREFIX",
                    help="Elastic Search event object prefix. (default: winlog)")
parser.add_argument("--es-user", dest="esuser", action="store", type=str, metavar="ESUSER",
                    help="Elastic Search ssl authentication user. (default: elastic)")
parser.add_argument("--es-pass", dest="espassword", action="store", type=str, metavar="ESPASSWORD",
                    help="Elastic Search ssl authentication password.")
parser.add_argument("--es-cafile", dest="escafile", action="store", type=str, metavar="ESCAFILE",
                    help="Elastic Search ssl cert file.")
parser.add_argument("--es", action="store_true", default=False,
                    help="Import data from Elastic Search. (default: False)")
parser.add_argument("--postes", action="store_true", default=False,
                    help="Post data to Elastic Search. (default: False)")
parser.add_argument("-z", "--timezone", dest="timezone", action="store", type=int, metavar="UTC",
                    help="Event log time zone. (for example: +9) (default: GMT)")
parser.add_argument("-f", "--from", dest="fromdate", action="store", type=str, metavar="DATE",
                    help="Parse Security Event log from this time. (for example: 2017-01-01T00:00:00)")
parser.add_argument("-t", "--to", dest="todate", action="store", type=str, metavar="DATE",
                    help="Parse Security Event log to this time. (for example: 2017-02-28T23:59:59)")
parser.add_argument("-c", "--config", dest="config", action="store", type=str, metavar="FILE",
                    help="Configuration file path. (default: config/config.yml)")
parser.add_argument("--case", dest="case", action="store", type=str, metavar="CASE_NAME",
                    help="[for Neo4j Enterprise] Case management option. If you want to manage each EVTX files in case. (default: neo4j)")
parser.add_argument("--create_user", dest="create_user", action="store", type=str, metavar="USER",
                    help="Create a new Neo4j user.")
parser.add_argument("--create_password", dest="create_password", action="store", type=str, metavar="PASSWORD",
                    help="Create a new Neo4j password.")
parser.add_argument("--role", dest="role", action="store", type=str, metavar="ROLE",
                    help="[for Neo4j Enterprise] User role option [admin, architect, reader]. (default: reader)")
parser.add_argument("--delete_user", dest="delete_user", action="store", type=str, metavar="USER",
                    help="Delete a Neo4j user.")
parser.add_argument("--add", action="store_true", default=False,
                    help="Add additional data to Neo4j database. (default: False)")
parser.add_argument("--delete", action="store_true", default=False,
                    help="Delete all nodes and relationships from this Neo4j database. (default: False)")
args = parser.parse_args()

statement_user = """
  MERGE (user:Username{ user: $user }) 
  SET user.rights = $rights, user.sid = $sid, user.rank = $rank, user.status = $status, 
      user.counts = $counts, user.counts4624 = $counts4624, user.counts4625 = $counts4625, 
      user.counts4768 = $counts4768, user.counts4769 = $counts4769, user.counts4776 = $counts4776, 
      user.detect = $detect
  RETURN user
  """

statement_ip = """
  MERGE (ip:IPAddress{ IP: $IP }) 
  SET ip.rank = $rank, ip.hostname = $hostname, ip.status = $status
  RETURN ip
  """

statement_r = """
  MATCH (user:Username{ user: $user })
  MATCH (ip:IPAddress{ IP: $IP })
  CREATE (ip)-[event:Event]->(user) 
  SET event.id = $id, event.logintype = $logintype, event.status = $status, 
      event.count = $count, event.authname = $authname, event.servicename = $servicename, 
      event.ticketencryptiontype = $ticketencryptiontype, event.date = $date
  RETURN user, ip
  """

statement_date = """
  MERGE (date:Date{ date: $Daterange }) 
  SET date.start = $start, date.end = $end
  RETURN date
  """

statement_domain = """
  MERGE (domain:Domain{ domain: $domain })
  RETURN domain
  """

statement_dr = """
  MATCH (domain:Domain{ domain: $domain })
  MATCH (user:Username{ user: $user })
  CREATE (user)-[group:Group]->(domain)
  RETURN user, domain
  """

statement_del = """
  MERGE (date:Deletetime{ date: $deletetime }) 
  SET date.user = $user, date.domain = $domain
  RETURN date
  """

statement_pl = """
  MERGE (id:ID{ id: $id }) 
  SET id.changetime = $changetime, id.category = $category, id.sub = $sub, id.user = $user
  RETURN id
  """

statement_pr_merge = """
  MERGE (user:Username{ user: $user })
  ON CREATE SET user.rights = $rights, user.sid = $sid, user.rank = 0.0, user.status = "-",
      user.counts = $zeros, user.counts4624 = $zeros, user.counts4625 = $zeros, user.counts4768 = $zeros,
      user.counts4769 = $zeros, user.counts4776 = $zeros, user.detect = $zeros
  WITH user
  MATCH (id:ID{ id: $id })
  CREATE (user)-[group:Policy]->(id)
  SET group.date = $date
  """

statement_pr = """
  MATCH (id:ID{ id: $id })
  MATCH (user:Username{ user: $user })
  CREATE (user)-[group:Policy]->(id) 
  SET group.date = $date
  RETURN user, id
  """

statement_cd = """
  CREATE DATABASE {case};
  """

statement_dd = """
  DROP DATABASE {case};
  """

statement_cu = """
  CREATE USER {username} SET PASSWORD $password CHANGE NOT REQUIRED;
  """

# for Neo4j enterprise edition
#statement_cu = """
#  CREATE USER {username} SET PASSWORD $password CHANGE NOT REQUIRED SET STATUS ACTIVE;
#  """

statement_au = """
  ALTER CURRENT USER SET PASSWORD FROM $oldPassword TO $newPassword;
  """

statement_du = """
  DROP USER {username};
  """

statement_su = """
  ALTER USER {username} SET STATUS {action};
  """

statement_role_add = """
  CREATE OR REPLACE ROLE {username}_role AS COPY OF {role};
  """

statement_role_revoke = """
  REVOKE ACCESS ON DATABASE {database} FROM {username}_role;
  """

statement_role_set = """
  GRANT ROLE {username}_role TO {username};
  """

statement_role_set_admin = """
  GRANT ROLE admin TO {username};
  """

statement_default_db_access = """
  GRANT ACCESS ON DATABASE neo4j TO {username}_role;
  """

statement_db_access = """
  GRANT ACCESS ON DATABASE {database} TO {username}_role;
  """

es_doc_user = """
  {{"@timestamp":"{datetime}", "user":"{user}", "rights":"{rights}", "sid":"{sid}", "status":"{status}", "rank":{rank}}}
  """

es_doc_ip = """
  {{"@timestamp":"{datetime}", "IP":"{IP}", "hostname":"{hostname}", "rank":{rank}}}
  """

if not has_flask_login:
    logger.error("[!] flask-login must be installed for this script.")
    sys.exit(1)

if not has_flask_sqlalchemy:
    logger.error("[!] flask-sqlalchemy must be installed for this script.")
    sys.exit(1)

if not has_pyyaml:
    logger.error("[!] pyyaml must be installed for this script.")
    sys.exit(1)

if not has_flask_wtf:
    logger.error("[!] flask_wtf must be installed for this script.")
    sys.exit(1)

if args.config:
    config_path = args.config
else:
    config_path = FPATH + "/config/config.yml"

with open(config_path, 'r') as config_open:
    config_data = yaml.safe_load(config_open)["settings"]


def _config_int(section, key, env_name, default):
    value = os.environ.get(env_name, config_data.get(section, {}).get(key, default))
    try:
        parsed_value = int(value)
        if parsed_value <= 0:
            return default
        return parsed_value
    except (TypeError, ValueError):
        return default


# neo4j password (environment variable wins over config.yml; never needs to be on argv)
NEO4J_PASSWORD_ENV = "LOGONTRACER_NEO4J_PASSWORD"
NEO4J_PASSWORD = os.environ.get(NEO4J_PASSWORD_ENV) or config_data["neo4j"]["NEO4J_PASSWORD"]
# neo4j user name
NEO4J_USER = config_data["neo4j"]["NEO4J_USER"]
# neo4j server
NEO4J_SERVER = config_data["neo4j"]["NEO4J_SERVER"]
# neo4j HTTP port (for legacy compatibility)
NEO4J_HTTP_PORT = config_data["neo4j"]["NEO4J_PORT"]
# neo4j Bolt port (for driver connections)
NEO4J_PORT = config_data["neo4j"]["WS_PORT"]
# Web application port
WEB_PORT = config_data["logontracer"]["WEB_PORT"]
# Web application address
WEB_HOST = config_data["logontracer"]["WEB_HOST"]
# Flag for SESSION_COOKIE_SECURE
USE_HTTPS = config_data["logontracer"]["SESSION_COOKIE_SECURE"]
# Websocket port
WS_PORT = config_data["neo4j"]["WS_PORT"]
# Elastic Search server
ES_SERVER = config_data["elastic"]["ES_SERVER"]
# Elastic index
ES_INDEX = config_data["elastic"]["ES_INDEX"]
# Elastic prefix
ES_PREFIX = config_data["elastic"]["ES_PREFIX"]
# Elastic auth user
ES_USER = config_data["elastic"]["ES_USER"]
# logontracer default user
default_user = config_data["logontracer"]["default_user"]
# logontracer default password
default_password = os.environ.get("LOGONTRACER_DEFAULT_PASSWORD") or config_data["logontracer"]["default_password"]
# logontracer user info database
database_name = config_data["logontracer"]["database_name"]
# Default neo4j database name
CASE_NAME = config_data["logontracer"]["default_case"]
# LogonTracer and Neo4j credential session timeout
SESSION_TIMEOUT_HOURS = _config_int("logontracer", "SESSION_TIMEOUT_HOURS", "LOGONTRACER_SESSION_TIMEOUT_HOURS", 6)
SESSION_TTL = datetime.timedelta(hours=SESSION_TIMEOUT_HOURS)
# Sigma rules url
SIGMA_URL = config_data["sigma"]["git_url"]
# Sigma scan result file
SIGMA_RESULTS_FILE = config_data["sigma"]["results"]

# Rule-based detection thresholds / allowlists (optional section)
DETECTION_CONFIG = config_data.get("detection") or {}
# Offline mode: no runtime access to GitHub/CDNs/OpenAI. Intended for pre-built
# Docker images used in closed networks.
OFFLINE_MODE = os.environ.get("LOGONTRACER_OFFLINE", "").lower() in ("1", "true", "yes", "on")

if args.user:
    NEO4J_USER = args.user

if args.password:
    NEO4J_PASSWORD = args.password
elif os.environ.get(NEO4J_PASSWORD_ENV):
    NEO4J_PASSWORD = os.environ[NEO4J_PASSWORD_ENV]

if args.server:
    NEO4J_SERVER = args.server

if args.port:
    WEB_PORT = args.port

if args.host:
    WEB_HOST = args.host

if args.wsport:
    WS_PORT = args.wsport
    # The CLI import connects with NEO4J_PORT: without this, --wsport was ignored
    # by -e/-x and the data went to the Bolt port in config.yml.
    NEO4J_PORT = args.wsport

# Server-side Bolt port when it differs from the one the browser uses (a container
# reaching neo4j:7687 while the browser uses the published 127.0.0.1:<port>).
if os.environ.get("LOGONTRACER_NEO4J_PORT"):
    if not re.fullmatch(r"[0-9]{1,5}", os.environ["LOGONTRACER_NEO4J_PORT"]):
        sys.exit("[!] LOGONTRACER_NEO4J_PORT must be a port number.")
    NEO4J_PORT = os.environ["LOGONTRACER_NEO4J_PORT"]

# Root of the per-case parse cache (default: <LogonTracer>/cache). Every Community
# instance uses database "neo4j", so separate cases need separate cache roots.
CACHE_ROOT = os.environ.get("LOGONTRACER_CACHE_DIR") or os.path.join(FPATH, 'cache')

if args.esserver:
    ES_SERVER = args.esserver

if args.esindex:
    ES_INDEX = args.esindex

if args.esprefix:
    ES_PREFIX = args.esprefix

if args.esuser:
    ES_USER = args.esuser

if args.espassword:
    ES_PASSWORD = args.espassword

if args.escafile:
    ES_CAFILE = args.escafile

if args.case:
    CASE_NAME = args.case

# Setup login user
app.config["SESSION_COOKIE_SECURE"] = USE_HTTPS
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = SESSION_TTL
app.config["REMEMBER_COOKIE_DURATION"] = SESSION_TTL
app.config["SESSION_REFRESH_EACH_REQUEST"] = True
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + database_name
try:
    app.config["MAX_CONTENT_LENGTH"] = int(os.environ.get("LOGONTRACER_MAX_UPLOAD_MB", "2048")) * 1024 * 1024
except ValueError:
    app.config["MAX_CONTENT_LENGTH"] = 2048 * 1024 * 1024

# Persist SECRET_KEY across restarts
_secret_key_file = os.path.join(FPATH, '.secret_key')
if os.path.exists(_secret_key_file):
    with open(_secret_key_file, 'rb') as _f:
        _secret_key = _f.read()
else:
    _secret_key = os.urandom(32)
    with open(_secret_key_file, 'wb') as _f:
        _f.write(_secret_key)
    os.chmod(_secret_key_file, 0o600)
app.config["SECRET_KEY"] = _secret_key

app.permanent_session_lifetime = SESSION_TTL

# Initialize SQLAlchemy
db = SQLAlchemy()
db.init_app(app)

# Server-side credential cache (opaque token in session, credentials in memory)
_cred_cache = {}
_cred_cache_lock = threading.Lock()
_hitl_cache = {}
_hitl_cache_lock = threading.Lock()
_agent_job_cache = {}
_agent_job_cache_lock = threading.Lock()
CREDENTIAL_CACHE_TTL = SESSION_TTL
HITL_SESSION_TTL = SESSION_TTL
AGENT_JOB_TTL = SESSION_TTL
HITL_MAX_CONTEXT_CHARS = 4000
HITL_MAX_TEXT_CHARS = 4000
HITL_MAX_HISTORY_STEPS = 50
try:
    AI_MAX_JSON_BYTES = int(os.environ.get("LOGONTRACER_AI_MAX_JSON_MB", "16")) * 1024 * 1024
except ValueError:
    AI_MAX_JSON_BYTES = 16 * 1024 * 1024


def _bounded_text(value, max_chars=HITL_MAX_TEXT_CHARS):
    """Return a bounded string for AI prompt inputs."""
    if value is None:
        return ""
    text = str(value)
    if len(text) > max_chars:
        return text[:max_chars]
    return text


def _json_request_too_large(data=None, max_bytes=AI_MAX_JSON_BYTES):
    """Protect AI endpoints from unbounded JSON bodies without affecting uploads."""
    if max_bytes <= 0:
        return False

    if request.content_length and request.content_length > max_bytes:
        return True
    if data is None:
        return False

    try:
        return len(json.dumps(data, ensure_ascii=False).encode("utf-8")) > max_bytes
    except (TypeError, ValueError):
        return True


def _sanitize_hitl_feedback(feedback):
    """Keep only expected Analyst feedback fields and enforce small bounds."""
    if not isinstance(feedback, dict):
        return None

    verdict = feedback.get("verdict", "unknown")
    if verdict not in {"malicious", "benign", "unknown"}:
        verdict = "unknown"

    next_step_decision = feedback.get("next_step_decision", "")
    if next_step_decision not in {"accept", "override", "end", ""}:
        next_step_decision = ""

    try:
        iteration = int(feedback.get("iteration", 0) or 0)
    except (TypeError, ValueError):
        iteration = 0

    return {
        "iteration": iteration,
        "verdict": verdict,
        "verdict_label": verdict,
        "analyst_prompt": _bounded_text(feedback.get("analyst_prompt")),
        "llm_next_step": _bounded_text(feedback.get("llm_next_step")),
        "next_step_decision": next_step_decision,
        "accepted_next_step": bool(feedback.get("accepted_next_step")),
        "custom_instruction": _bounded_text(feedback.get("custom_instruction")),
        "reviewed_at": _bounded_text(feedback.get("reviewed_at"), 80)
    }


def _hitl_owner_key():
    """Scope HITL sessions to the authenticated UI user and selected case."""
    return f"{session.get('username', '')}:{session.get('case', CASE_NAME)}"


def _cleanup_hitl_sessions():
    now = utc_now()
    expired_ids = [
        session_id
        for session_id, entry in _hitl_cache.items()
        if entry.get("expires", now) < now
    ]
    for session_id in expired_ids:
        _hitl_cache.pop(session_id, None)


def _create_hitl_session(initial_context):
    session_id = secrets.token_urlsafe(32)
    now = utc_now()
    _hitl_cache[session_id] = {
        "owner": _hitl_owner_key(),
        "case": session.get("case", CASE_NAME),
        "context": _bounded_text(initial_context, HITL_MAX_CONTEXT_CHARS),
        "iteration": 0,
        "investigation_history": [],
        "discovered_threats": [],
        "analyst_feedback": [],
        "max_iterations": None,
        "created": now,
        "expires": now + HITL_SESSION_TTL
    }
    return session_id, _hitl_cache[session_id]


def _get_hitl_session(session_id):
    if not session_id:
        return None

    with _hitl_cache_lock:
        _cleanup_hitl_sessions()
        entry = _hitl_cache.get(session_id)
        if not entry or entry.get("owner") != _hitl_owner_key():
            return None
        entry["expires"] = utc_now() + HITL_SESSION_TTL
        return entry


def _drop_hitl_session(session_id):
    if session_id:
        with _hitl_cache_lock:
            _hitl_cache.pop(session_id, None)


def _drop_hitl_sessions_for_owner(owner):
    if not owner:
        return
    with _hitl_cache_lock:
        stale_ids = [
            session_id
            for session_id, entry in _hitl_cache.items()
            if entry.get("owner") == owner
        ]
        for session_id in stale_ids:
            _hitl_cache.pop(session_id, None)


def _cleanup_agent_jobs():
    now = utc_now()
    expired_ids = [
        job_id
        for job_id, entry in _agent_job_cache.items()
        if entry.get("expires", now) < now
    ]
    for job_id in expired_ids:
        _agent_job_cache.pop(job_id, None)


def _create_agent_job(owner, initial_context):
    job_id = secrets.token_urlsafe(32)
    now = utc_now()
    with _agent_job_cache_lock:
        _cleanup_agent_jobs()
        _agent_job_cache[job_id] = {
            "owner": owner,
            "status": "running",
            "context": _bounded_text(initial_context, HITL_MAX_CONTEXT_CHARS),
            "iterations_run": 0,
            "max_iterations": None,
            "threats_discovered": 0,
            "investigation_history": [],
            "discovered_threats": [],
            "final_report": None,
            "error": None,
            "created": now,
            "updated": now,
            "expires": now + AGENT_JOB_TTL
        }
    return job_id


def _update_agent_job(job_id, **updates):
    with _agent_job_cache_lock:
        entry = _agent_job_cache.get(job_id)
        if not entry:
            return
        entry.update(copy.deepcopy(updates))
        entry["updated"] = utc_now()
        entry["expires"] = utc_now() + AGENT_JOB_TTL


def _get_agent_job(job_id):
    if not job_id:
        return None

    with _agent_job_cache_lock:
        _cleanup_agent_jobs()
        entry = _agent_job_cache.get(job_id)
        if not entry or entry.get("owner") != _hitl_owner_key():
            return None
        entry["expires"] = utc_now() + AGENT_JOB_TTL
        return copy.deepcopy(entry)


def _agent_job_response(job_id, entry):
    status = entry.get("status", "running")
    return {
        "success": entry.get("success", status != "failed"),
        "job_id": job_id,
        "status": status,
        "investigation_completed": status == "completed",
        "iterations_run": entry.get("iterations_run", 0),
        "max_iterations": entry.get("max_iterations"),
        "threats_discovered": entry.get("threats_discovered", 0),
        "investigation_history": entry.get("investigation_history", []),
        "discovered_threats": entry.get("discovered_threats", []),
        "final_report": entry.get("final_report"),
        "error": entry.get("error")
    }


def _run_agent_job(job_id, initial_context, neo4j_uri, neo4j_user, neo4j_password, database):
    """Run an autonomous agent outside the request thread and publish step snapshots."""
    from intelligence.agent_engine import LLMDetectionAgent

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    try:
        with app.app_context():
            agent = LLMDetectionAgent(neo4j_uri, neo4j_user, neo4j_password, database)
            _update_agent_job(job_id, max_iterations=agent.max_iterations)

            def publish_progress(snapshot):
                _update_agent_job(job_id, **snapshot)

            result = loop.run_until_complete(
                agent.run_autonomous_detection(initial_context, publish_progress)
            )
            _update_agent_job(
                job_id,
                **result,
                status="completed" if result.get("success") else "failed"
            )
    except Exception as e:
        logger.error(f"Background agent detection error: {str(e)}")
        _update_agent_job(job_id, status="failed", success=False, error=str(e))
    finally:
        loop.close()


def store_neo4j_creds(username, password):
    """Store Neo4j credentials server-side; save only opaque key in session."""
    cache_key = secrets.token_urlsafe(32)
    expires = utc_now() + CREDENTIAL_CACHE_TTL
    with _cred_cache_lock:
        _cred_cache[cache_key] = {"username": username, "password": password, "expires": expires}
    session["neo4j_cache_key"] = cache_key

def get_neo4j_creds():
    """Retrieve Neo4j credentials from server-side cache."""
    cache_key = session.get("neo4j_cache_key")
    if not cache_key:
        return None, None
    with _cred_cache_lock:
        entry = _cred_cache.get(cache_key)
        if entry is None:
            return None, None
        if entry["expires"] < utc_now():
            _cred_cache.pop(cache_key, None)
            return None, None
        entry["expires"] = utc_now() + CREDENTIAL_CACHE_TTL
        return entry["username"], entry["password"]

def invalidate_neo4j_creds():
    """Remove credentials from server-side cache on logout."""
    hitl_owner = _hitl_owner_key()
    cache_key = session.get("neo4j_cache_key")
    if cache_key:
        with _cred_cache_lock:
            _cred_cache.pop(cache_key, None)
        session.pop("neo4j_cache_key", None)
    _drop_hitl_sessions_for_owner(hitl_owner)

# Initialize CSRF protection
csrf = CSRFProtect(app)

@app.context_processor
def inject_template_helpers():
    def vendor_asset(local_path, cdn_url):
        return local_path if OFFLINE_MODE else cdn_url

    return {
        "offline_mode": OFFLINE_MODE,
        "vendor_asset": vendor_asset,
    }

@app.after_request
def set_csrf_cookie(response):
    response.set_cookie('csrf_token', generate_csrf(), samesite='Lax')
    return response

@app.after_request
def set_security_headers(response):
    """Add security headers to every response."""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    # Legacy XSS auditor is removed from modern browsers and can introduce leaks; OWASP recommends 0
    response.headers['X-XSS-Protection'] = '0'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    if USE_HTTPS:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    # Content-Security-Policy: allow inline scripts (required for current templates)
    # and Neo4j bolt connections via connect-src. CDN origins are disabled in
    # offline mode because all frontend dependencies are served from static/vendor.
    # NOTE: 'unsafe-eval' is intentionally NOT included. None of the bundled
    # frontend libraries (jQuery, cytoscape, moment, neo4j-driver, DataTables,
    # bootstrap) require eval()/new Function() for normal operation, so blocking
    # it removes a common XSS escalation path. 'unsafe-inline' is still required
    # because the templates rely on inline <script> blocks and onclick handlers;
    # removing it needs a full nonce-based refactor (tracked separately).
    _cdn = ""
    if not OFFLINE_MODE:
        _cdn = (
            "https://cdn.jsdelivr.net "
            "https://cdnjs.cloudflare.com "
            "https://ajax.googleapis.com "
            "https://cdn.datatables.net "
            "https://maxcdn.bootstrapcdn.com "
            "https://use.fontawesome.com"
        )
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' " + _cdn + "; "
        "style-src 'self' 'unsafe-inline' " + _cdn + "; "
        "img-src 'self' data: blob:; "
        "font-src 'self' data: " + _cdn + "; "
        "connect-src 'self' bolt: bolts: bolt+ssc: wss: ws:; "
        "frame-ancestors 'none'"
    )
    return response

# Initialize rate limiter
if has_flask_limiter:
    limiter = Limiter(
        get_remote_address,
        app=app,
        default_limits=[],
        storage_uri="memory://"
    )
else:
    # No-op limiter stub when flask-limiter is not installed
    class _NoopLimiter:
        def limit(self, *args, **kwargs):
            return lambda f: f
    limiter = _NoopLimiter()

# Initialize LoginManager
login_manager = LoginManager()
login_manager.init_app(app)

# Define User model
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), nullable=False, unique=True)
    urole = db.Column(db.String(20))

    def __init__(self, username, urole):
            self.username = username
            self.urole = urole
    def get_id(self):
            return self.id
    def get_username(self):
            return self.username
    def get_urole(self):
            return self.urole


class SettingForm(FlaskForm):
    password1 = PasswordField('Password', validators=[DataRequired(), EqualTo('password2', message='Passwords must match.'), Length(min=12, max=128)])
    password2 = PasswordField('Password (again)', validators=[DataRequired(), Length(min=12, max=128)])

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(),
        Length(min=3, max=50),
        Regexp(r'^[a-zA-Z0-9_-]+$',
               message='Username can only contain letters, numbers, underscores, and hyphens.')
    ])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=1, max=128)])

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(),
        Length(min=3, max=50),
        Regexp(r'^[a-zA-Z0-9_-]+$',
               message='Username can only contain letters, numbers, underscores, and hyphens.')
    ])
    password1 = PasswordField('Password', validators=[DataRequired(), EqualTo('password2', message='Passwords must match.'), Length(min=12, max=128)])
    password2 = PasswordField('Password (again)', validators=[DataRequired(), Length(min=12, max=128)])

    def validate_username(self, username):
        user = User.query.filter_by(username=username.data).first()
        if user is not None:
            raise ValidationError('This username is already registered.')

class CaseForm(FlaskForm):
    case = StringField('Case', validators=[DataRequired()])


def _env_int(name, default):
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _env_float(name, default):
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


class AISettingForm(FlaskForm):
    ai_enabled = BooleanField('Enable AI Analysis')
    llm_provider = SelectField('LLM Provider',
                              choices=[('openai', 'OpenAI'),
                                     ('ollama', 'Ollama (Local LLM)')],
                              default=os.environ.get('LOGONTRACER_LLM_PROVIDER', 'openai').lower())
    # PasswordField never renders the stored value back into the HTML (hide_value=True)
    openai_api_key = PasswordField('OpenAI API Key', validators=[Optional()])
    openai_model = SelectField('OpenAI Model', 
                              choices=[('gpt-5', 'GPT-5'),
                                     ('gpt-5-mini', 'GPT-5 Mini'),
                                     ('gpt-5.1', 'GPT-5.1'),
                                     ('gpt-5.2', 'GPT-5.2'),
                                     ('gpt-5.4', 'GPT-5.4'),
                                     ('gpt-5.4-mini', 'GPT-5.4 Mini'),],
                              default='gpt-5-mini')
    llm_base_url = StringField('Ollama Base URL', default=os.environ.get('OLLAMA_BASE_URL', 'http://ollama:11434/v1'), validators=[Optional()])
    ollama_model = StringField('Ollama Model', default=os.environ.get('OLLAMA_MODEL', 'gpt-oss:20b'), validators=[Optional()])
    ollama_context_length = IntegerField('Ollama Context Length', default=_env_int('OLLAMA_CONTEXT_LENGTH', 32768), validators=[Optional()])
    ollama_keep_alive = StringField('Ollama Keep Alive', default=os.environ.get('OLLAMA_KEEP_ALIVE', '30m'), validators=[Optional()])
    max_completion_tokens = IntegerField('Max Completion Tokens', default=_env_int('LOGONTRACER_MAX_COMPLETION_TOKENS', 8000), validators=[Optional()])
    temperature = FloatField('Temperature', default=_env_float('LOGONTRACER_TEMPERATURE', 0), validators=[Optional()])
    agent_max_iterations = IntegerField('Agent Max Iterations', default=_env_int('LOGONTRACER_AGENT_MAX_ITERATIONS', 10), validators=[Optional()])
    response_language = SelectField('Response Language',
                                  choices=[('en', 'English'),
                                         ('ja', '日本語 (Japanese)'),
                                         ('fr', 'Français (French)')],
                                  default='en')

class AISetting(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ai_enabled = db.Column(db.Boolean, default=True)  # default Enable
    llm_provider = db.Column(db.String(20), default=os.environ.get('LOGONTRACER_LLM_PROVIDER', 'openai').lower())
    openai_api_key = db.Column(db.String(255), nullable=True)
    openai_model = db.Column(db.String(50), default='gpt-5-mini')
    llm_base_url = db.Column(db.String(255), default=os.environ.get('OLLAMA_BASE_URL', 'http://ollama:11434/v1'))
    ollama_model = db.Column(db.String(100), default=os.environ.get('OLLAMA_MODEL', 'gpt-oss:20b'))
    ollama_context_length = db.Column(db.Integer, default=_env_int('OLLAMA_CONTEXT_LENGTH', 32768))
    ollama_keep_alive = db.Column(db.String(20), default=os.environ.get('OLLAMA_KEEP_ALIVE', '30m'))
    max_completion_tokens = db.Column(db.Integer, default=lambda: _env_int('LOGONTRACER_MAX_COMPLETION_TOKENS', 8000))
    temperature = db.Column(db.Float, default=lambda: _env_float('LOGONTRACER_TEMPERATURE', 0))
    agent_max_iterations = db.Column(db.Integer, default=lambda: _env_int('LOGONTRACER_AGENT_MAX_ITERATIONS', 10))
    response_language = db.Column(db.String(10), default='en')  # Language for AI responses
    created_at = db.Column(db.DateTime, default=utc_now_naive)
    updated_at = db.Column(db.DateTime, default=utc_now_naive, onupdate=utc_now_naive)


def _ensure_ai_setting_schema():
    """Add local LLM settings columns for existing SQLite databases."""
    try:
        from sqlalchemy import inspect, text

        inspector = inspect(db.engine)
        table_names = inspector.get_table_names()
        if 'ai_setting' not in table_names:
            return

        existing_columns = {column['name'] for column in inspector.get_columns('ai_setting')}
        column_defs = {
            'llm_provider': "VARCHAR(20) DEFAULT 'openai'",
            'llm_base_url': "VARCHAR(255) DEFAULT 'http://ollama:11434/v1'",
            'ollama_model': "VARCHAR(100) DEFAULT 'gpt-oss:20b'",
            'ollama_context_length': "INTEGER DEFAULT 32768",
            'ollama_keep_alive': "VARCHAR(20) DEFAULT '30m'"
        }

        for column_name, column_type in column_defs.items():
            if column_name not in existing_columns:
                db.session.execute(text(f"ALTER TABLE ai_setting ADD COLUMN {column_name} {column_type}"))

        db.session.commit()
    except Exception as e:
        db.session.rollback()
        logger.warning(f"Failed to ensure AI setting schema: {str(e)}")

# Initialize database tables and default user
with app.app_context():
    db.create_all()
    _ensure_ai_setting_schema()
    
    user_query = User.query.filter_by(username=default_user).first()
    if user_query is None:
        create_user = User(username=default_user, urole="ADMIN")
        db.session.add(create_user)
        db.session.commit()

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

@login_manager.unauthorized_handler
def unauthorized():
    return redirect('/login')

# Web application logging decorater
def http_request_logging(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        try:
            app.logger.info('%s - %s - %s - %s', request.remote_addr, request.method, request.url, request.query_string)
        except Exception as e:
            app.logger.exception(e)
            pass
        return f(*args, **kwargs)
    return decorated_function


def is_safe_path(base_dir, user_path):
    """
    Validate that a user-provided path is within the allowed base directory.

    Args:
        base_dir: The allowed base directory (absolute path)
        user_path: The user-provided path to validate
    
    Returns:
        bool: True if the path is safe, False otherwise
    """
    # Resolve both paths to absolute, normalized paths
    base_dir = os.path.realpath(base_dir)
    full_path = os.path.realpath(os.path.join(base_dir, user_path))
    
    # Check if the resolved path is within the base directory
    return full_path.startswith(base_dir + os.sep) or full_path == base_dir


def sanitize_filename(filename, file_type=None):
    """
    Sanitize a filename. Only allows alphanumeric characters and safe punctuation.

    Args:
        filename: The filename to sanitize
        file_type: Optional file type restriction ('evtx', 'xml', etc.)
    
    Returns:
        tuple: (sanitized_filename or None, error_message or None)
    """
    if not filename or not isinstance(filename, str):
        return None, "Filename is required"
    
    # Check length limit
    if len(filename) > 255:
        return None, "Filename too long (max 255 characters)"
    
    dangerous_patterns = ['..', '\x00', '\n', '\r', '\t', '/', '\\', '|', ';', '&', '$', '`', '>', '<', '\'', '"']
    for pattern in dangerous_patterns:
        if pattern in filename:
            return None, f"Filename contains forbidden characters"
    
    # Whitelist check on ORIGINAL input: Only allow alphanumeric, dash, underscore, dot, and space
    if not ALLOWED_FILENAME_PATTERN.match(filename):
        return None, "Filename contains invalid characters (only alphanumeric, dash, underscore, dot, and space allowed)"
    
    # Now safe to use basename (should be same as input since no path separators allowed)
    filename = os.path.basename(filename)
    
    # Check for empty filename after basename
    if not filename:
        return None, "Invalid filename"
    
    # Check for file type restriction
    if file_type:
        if file_type.lower() == 'evtx':
            if not ALLOWED_EVTX_FILENAME_PATTERN.match(filename):
                return None, "Only .evtx files are allowed"
        elif file_type.lower() == 'xml':
            if not filename.lower().endswith('.xml'):
                return None, "Only .xml files are allowed"
    
    # Prevent hidden files (starting with dot)
    if filename.startswith('.'):
        return None, "Hidden files are not allowed"
    
    return filename, None


def validate_relative_path(path, allowed_prefixes=None):
    """
    Validate a relative path for security.
    Uses whitelist approach - only allows specific characters.
    
    Args:
        path: The path to validate
        allowed_prefixes: List of allowed path prefixes (e.g., ['sigma', 'upload'])
    
    Returns:
        tuple: (is_valid, error_message)
    """
    if not path or not isinstance(path, str):
        return False, "Path is required"
    
    # Check length limit
    if len(path) > 500:
        return False, "Path too long (max 500 characters)"
    
    # Check for null bytes and control characters
    if '\x00' in path or any(ord(c) < 32 for c in path):
        return False, "Invalid characters in path"
    
    # Reject parent directory references
    if '..' in path:
        return False, "Directory traversal not allowed"
    
    # Check for absolute paths
    if path.startswith('/') or (len(path) > 1 and path[1] == ':'):
        return False, "Absolute paths not allowed"
    
    # Whitelist: Only allow alphanumeric, underscore, dash, dot, and forward slash
    if not ALLOWED_PATH_PATTERN.match(path):
        return False, "Path contains invalid characters (only alphanumeric, underscore, dash, dot, and slash allowed)"
    
    # Check for double slashes
    if '//' in path:
        return False, "Invalid path format"
    
    # Check allowed prefixes if specified
    if allowed_prefixes:
        if not any(path == prefix or path.startswith(prefix + '/') for prefix in allowed_prefixes):
            return False, f"Path must start with one of: {', '.join(allowed_prefixes)}"
    
    return True, None


def validate_input_string(value, field_name, max_length=200, allowed_pattern=None):
    """
    Generic input validation for string values.
    
    Args:
        value: The input value to validate
        field_name: Name of the field (for error messages)
        max_length: Maximum allowed length
        allowed_pattern: Regex pattern for allowed characters (optional)
    
    Returns:
        tuple: (is_valid, error_message)
    """
    if value is None:
        return False, f"{field_name} is required"
    
    if not isinstance(value, str):
        return False, f"{field_name} must be a string"
    
    if len(value) > max_length:
        return False, f"{field_name} too long (max {max_length} characters)"
    
    # Check for null bytes and control characters
    if '\x00' in value or any(ord(c) < 32 and c not in '\n\r\t' for c in value):
        return False, f"{field_name} contains invalid characters"
    
    # Check allowed pattern if specified
    if allowed_pattern and not allowed_pattern.match(value):
        return False, f"{field_name} contains invalid characters"
    
    return True, None


def is_valid_timezone(value):
    """
    Validate a UTC timezone offset string.
    Accepts integer values in the range -12 to +14 (inclusive),
    which covers all real-world UTC offsets defined by ISO 8601.

    Args:
        value: The timezone string to validate (e.g. "9", "-5", "14")

    Returns:
        bool: True if valid, False otherwise
    """
    if not isinstance(value, str):
        return False
    # Must be an optional leading minus followed by 1-2 digits
    if not re.fullmatch(r"-?[0-9]{1,2}", value):
        return False
    tz_int = int(value)
    return -12 <= tz_int <= 14


# Costom login_required with role
def login_required(role="ANY"):
    def wrapper(fn):
        @wraps(fn)
        def decorated_view(*args, **kwargs):
            # Ensure Neo4j is imported for authenticated routes
            ensure_neo4j_imported()
            if not current_user.is_authenticated:
               return login_manager.unauthorized()
            # Neo4j credentials live only in server memory: after a restart the browser session
            # is still valid but the credentials are gone. End the session and ask for a new login
            # instead of failing later inside the route.
            if get_neo4j_creds()[0] is None:
                logger.info("[+] Neo4j credentials not in cache (server restart or expiry); login required.")
                logout_user()
                session.clear()
                if request.method != "GET" or request.headers.get("X-Requested-With") == "XMLHttpRequest" \
                        or request.headers.get("X-CSRFToken"):
                    return "LOGIN_REQUIRED", 401
                return login_manager.unauthorized()
            urole = current_user.get_urole()
            if ((urole != role) and (role != "ANY")):
                return login_manager.unauthorized()
            return fn(*args, **kwargs)
        return decorated_view
    return wrapper


# Web application login page
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute; 50 per hour")
@http_request_logging
@with_neo4j
def login():
    if current_user.is_authenticated:
        return redirect('/')

    session.permanent = True
    session["case"] = CASE_NAME

    form = LoginForm(request.form)
    if form.validate_on_submit():
        username = form.username.data
        password = form.password.data
        remember = True if request.form.get("remember") else False

        # Server-side username format check
        if not USERNAME_PATTERN.match(username):
            return render_template('login.html', form=form,
                                   messages=Markup('<div class="alert alert-danger" role="alert">Invalid username format.</div>'))

        session["username"] = username
        store_neo4j_creds(username, password)

        try:
            # Test Neo4j connection with user credentials
            neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
            driver = GraphDatabase.driver(neo4j_uri, auth=(username, password))
            with driver.session() as test_session:
                test_session.run("RETURN 1")
            driver.close()

            user = User.query.filter_by(username=username).first()
            logger.info("[+] login user {0}.".format(username))
            login_user(user, remember=remember)
            return redirect('/')
        except Exception as e:
            logger.error("[!] login failed user {0}: {1}".format(username, str(e)))
            return render_template('login.html', form=form,
                                   messages=Markup('<div class="alert alert-danger" role="alert">Invalid username or password.</div>'))

    return render_template('login.html', form=form, messages="")


# Web application signup page
@app.route('/signup', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ADMIN")
def signup():
    form = RegistrationForm(request.form)
    if form.validate_on_submit():
        username = form.username.data
        password = form.password1.data
        admin = True if request.form.get("admin") else False

        if admin:
            role = "ADMIN"
            role_neo4j = "admin"
        else:
            role = "USER"
            role_neo4j = "architect"

        with app.app_context():
            user = User(username=username, urole=role)
            db.session.add(user)
            db.session.commit()

        try:
            # Use admin credentials for user creation
            neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
            _admin_user, _admin_pass = get_neo4j_creds()
            if _admin_user is None:
                return render_template('signup.html', form=form, messages=Markup('<div class="alert alert-danger" role="alert">Session expired. Please log in again.</div>'))
            admin_driver = GraphDatabase.driver(neo4j_uri, auth=(_admin_user, _admin_pass))
        except Exception as e:
            logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
            return render_template('signup.html', form=form, messages=Markup('<div class="alert alert-danger" role="alert">Database connection failed.</div>'))

        create_neo4j_user(admin_driver, username, password, role_neo4j)
        admin_driver.close()

        return redirect('/')
    else:
        return render_template('signup.html', form=form)


# Web application change password page
@app.route('/setting', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ANY")
def setting():
    form = SettingForm(request.form)
    if form.validate_on_submit():
        username = current_user.username
        password = form.password1.data

        with app.app_context():
            user_query = User.query.filter_by(username=username).first()
            db.session.delete(user_query)
            db.session.commit()

            user = User(username=username, urole=user_query.urole)
            db.session.add(user)
            db.session.commit()

        try:
            # Use current user credentials to connect
            neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
            _cur_user, _cur_pass = get_neo4j_creds()
            if _cur_user is None:
                return render_template('setting.html', form=form, messages=Markup('<div class="alert alert-danger" role="alert">Session expired. Please log in again.</div>'))
            driver = GraphDatabase.driver(neo4j_uri, auth=(_cur_user, _cur_pass))
        except Exception as e:
            logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
            return render_template('setting.html', form=form, messages=Markup('<div class="alert alert-danger" role="alert">Database connection failed.</div>'))

        try:
            with driver.session(database="system") as neo4j_session:
                neo4j_session.run(statement_au, {"oldPassword": _cur_pass, "newPassword": password})
            logger.info("[+] Change user {0} password for neo4j.".format(username))

            # Update server-side credential cache with new password
            store_neo4j_creds(username, password)

        except Exception as e:
            if "User does not exist" in str(e):
                logger.error("[!] User does not exist {0}.".format(username))
            elif "Unsupported administration command" in str(e):
                logger.error("[!] Can't change password.")
            else:
                logger.error(str(e))
        finally:
            driver.close()

        return redirect('/')
    else:
        return render_template('setting.html', form=form)


# Web application logout
@app.route('/logout')
@http_request_logging
@login_required(role="ANY")
def logout():
    invalidate_neo4j_creds()
    logout_user()
    return redirect('/login')


# Web application create case
@app.route('/addcase', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ADMIN")
def addcase():
    # Check if user has access to Enterprise features
    try:
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        _u, _p = get_neo4j_creds()
        if _u is None:
            return redirect('/login')
        driver = GraphDatabase.driver(neo4j_uri, auth=(_u, _p))

        if not check_neo4j_enterprise(driver):
            driver.close()
            flash('Case management is only available with Neo4j Enterprise edition.', 'warning')
            return render_template("index.html", case_name=CASE_NAME)
    except Exception as e:
        logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
        flash('Database connection failed.', 'error')
        return render_template("index.html", case_name=CASE_NAME)

    form = CaseForm(request.form)
    if form.validate_on_submit():
        case = form.case.data
        if not re.search(r"\A[0-9a-zA-Z]{2,20}\Z", case):
            driver.close()
            return render_template('addcase.html', form=form,
                                   messages=Markup('<div class="alert alert-danger" role="alert">You can use letters upper/lowercase and numbers.</div>'))

        session["case"] = case
        create_database(driver, case)
        driver.close()

        return render_template("index.html", case_name=case)
    else:
        driver.close()
        return render_template('addcase.html', form=form, messages='')


# Web application delete case
@app.route('/delcase', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ADMIN")
def delcase():
    # Check if user has access to Enterprise features
    try:
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        _u, _p = get_neo4j_creds()
        if _u is None:
            return redirect('/login')
        driver = GraphDatabase.driver(neo4j_uri, auth=(_u, _p))

        if not check_neo4j_enterprise(driver):
            driver.close()
            flash('Case management is only available with Neo4j Enterprise edition.', 'warning')
            return render_template("delcase.html", case_name=session["case"],
                                   messages=Markup('<div><div class="alert alert-danger" role="alert">This feature is in Neo4j Enterprise.</div></div>'))
    except Exception as e:
        logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
        flash('Database connection failed.', 'error')
        return render_template("index.html", case_name=CASE_NAME)

    if request.method == "POST":
        case_name = request.form.get('caseName')

        if re.search(r"\A[0-9a-zA-Z]{2,20}\Z", case_name):
            delete_database(driver, case_name)
            message = Markup('<div><div class="alert alert-success" role="alert">Deleted case ') + escape(case_name) + Markup('</div></div>')
        else:
            message = Markup('<div><div class="alert alert-danger" role="alert">Invalid case name.</div></div>')

        driver.close()
        return render_template("delcase.html", case_name=session["case"], messages=message)
    else:
        driver.close()
        return render_template("delcase.html", case_name=session["case"], messages='')


# Web application change case
@app.route('/changecase', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ANY")
def changecase():
    if request.method == "POST":
        case_name = request.form.get('caseName')
        if not re.search(r"\A[0-9a-zA-Z]{2,20}\Z", case_name):
            return redirect('/')

        session["case"] = case_name

        return render_template("index.html", case_name=case_name)
    else:
        return render_template("changecase.html")


@app.route('/changecase_t', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ANY")
def changecase_t():
    if request.method == "POST":
        case_name = request.form.get('caseName')
        if not re.search(r"\A[0-9a-zA-Z]{2,20}\Z", case_name):
            return redirect('/')

        session["case"] = case_name

        return render_template("timeline.html", case_name=case_name)
    else:
        return render_template("changecase.html")


# Web application add case management
@app.route('/casemng', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ADMIN")
def case_management():
    # Check if user has access to Enterprise features
    try:
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        _u, _p = get_neo4j_creds()
        if _u is None:
            return redirect('/login')
        driver = GraphDatabase.driver(neo4j_uri, auth=(_u, _p))

        if not check_neo4j_enterprise(driver):
            driver.close()
            flash('Case management is only available with Neo4j Enterprise edition.', 'warning')
            return render_template("casemng.html", case_name=session["case"],
                                   messages=Markup('<div><div class="alert alert-danger" role="alert">This feature is in Neo4j Enterprise.</div></div>'))
    except Exception as e:
        logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
        flash('Database connection failed.', 'error')
        return render_template("index.html", case_name=CASE_NAME)

    if request.method == "POST":
        user = request.form.get("userSelect")
        case_name = request.form.get('caseName')

        if not re.search(UCHECK, user) and re.search(r"\A[0-9a-zA-Z]{2,20}\Z", case_name):
            add_db_access_role(driver, user, case_name)
            message = Markup('<div><div class="alert alert-success" role="alert">Added access role for case ') + escape(case_name) + Markup(' of user ') + escape(user) + Markup('</div></div>')
        else:
            message = Markup('<div><div class="alert alert-danger" role="alert">Invalid user or case name.</div></div>')

        driver.close()
        return render_template("casemng.html", case_name=session["case"], messages=message)
    else:
        driver.close()
        return render_template("casemng.html", case_name=session["case"], messages='')


# Web application delete case management
@app.route('/delcasemng', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ADMIN")
def case_management_del():
    # Check if user has access to Enterprise features
    try:
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        _u, _p = get_neo4j_creds()
        if _u is None:
            return redirect('/login')
        driver = GraphDatabase.driver(neo4j_uri, auth=(_u, _p))

        if not check_neo4j_enterprise(driver):
            driver.close()
            flash('Case management is only available with Neo4j Enterprise edition.', 'warning')
            return render_template("delcasemng.html", case_name=session["case"],
                                   messages=Markup('<div><div class="alert alert-danger" role="alert">This feature is in Neo4j Enterprise.</div></div>'))
    except Exception as e:
        logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
        flash('Database connection failed.', 'error')
        return render_template("index.html", case_name=CASE_NAME)

    if request.method == "POST":
        user_db = [userlist.split("_") for userlist in request.form.getlist("userlist")]

        messages = []
        for user_data in user_db:
            if len(user_data) >= 2:
                user = user_data[0]
                dbname = user_data[1]
                if not re.search(UCHECK, user) and re.search(r"\A[0-9a-zA-Z]{2,20}\Z", dbname):
                    delete_db_access_role(driver, user, dbname)
                    messages.append(Markup('<div class="alert alert-success" role="alert">Deleted access role for case ') + escape(dbname) + Markup(' of user ') + escape(user) + Markup('</div>'))

        driver.close()
        if messages:
            message_html = Markup('<div>') + Markup('').join(messages) + Markup('</div>')
        else:
            message_html = Markup('<div><div class="alert alert-info" role="alert">No valid selections processed.</div></div>')
        return render_template("delcasemng.html", case_name=session["case"], messages=message_html)
    else:
        driver.close()
        return render_template("delcasemng.html", case_name=session["case"], messages='')


# Web application user management
@app.route('/usermng', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ADMIN")
def user_management():
    if request.method == "POST":
        users = [userlist.removeprefix("Check_") for userlist in request.form.getlist("userlist")]
        action = request.form.get("action", "")

        VALID_ACTIONS = {"delete", "suspended", "active"}
        if action not in VALID_ACTIONS:
            logger.warning("[!] Security: Invalid action rejected: %s", action)
            return render_template("usermng.html")

        try:
            neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
            _u, _p = get_neo4j_creds()
            if _u is None:
                return redirect('/login')
            driver = GraphDatabase.driver(neo4j_uri, auth=(_u, _p))
        except Exception as e:
            logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
            return render_template("usermng.html")

        if action == "delete":
            for user in users:
                if not re.search(UCHECK, user):
                    delete_neo4j_user(driver, user)
                    with app.app_context():
                        user_query = User.query.filter_by(username=user).first()
                        if user_query:
                            db.session.delete(user_query)
                            db.session.commit()
        elif action in ("suspended", "active"):
            for user in users:
                if not re.search(UCHECK, user):
                    change_status_neo4j_user(driver, user, action)

        driver.close()
        return render_template("usermng.html")
    else:
        return render_template("usermng.html")


# Web application index.html
@app.route('/')
@http_request_logging
@login_required(role="ANY")
def index():
    return render_template("index.html", case_name=session["case"])


# Timeline view
@app.route('/timeline')
@login_required(role="ANY")
@http_request_logging
def timeline():
    return render_template("timeline.html", case_name=session["case"])


# Web application logs
@app.route('/log')
@login_required(role="ANY")
def logs():
    from flask import Response
    log_path = os.path.join(FPATH, "static", "logontracer.log")
    # Before the first import (or right after an upload, before the parser writes) the file may not exist yet.
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
            logdata = lf.read()
    except FileNotFoundError:
        logdata = ""
    return Response(logdata, mimetype='text/plain')


# Sigma rule scan results
@app.route('/sigma')
@login_required(role="ANY")
def sigma():
    # Support both JSON and CSV formats
    json_path = FPATH + "/static/" + SIGMA_RESULTS_FILE
    
    if os.path.exists(json_path):
        with open(json_path, "r", encoding='utf-8') as sf:
            sigma_data = json.load(sf)
        return jsonify(sigma_data)
    else:
        return jsonify({"error": "No Sigma results found"}), 404


# Sigma detection results view
@app.route('/sigma_view')
@login_required(role="ANY")
@http_request_logging
def sigma_view():
    return render_template("sigma.html", neo4j_user=session["username"], case_name=session["case"])


# Neo4j API endpoints
def _browser_neo4j_server():
    """Return a Neo4j host name reachable from the user's browser."""
    configured_host = os.environ.get("LOGONTRACER_BROWSER_NEO4J_SERVER")
    if configured_host:
        return configured_host

    # X-Forwarded-Host is client-controlled unless a proxy overwrites it; it decides where the
    # browser sends the Neo4j password, so only honour it when explicitly configured.
    forwarded_host = None
    if os.environ.get("LOGONTRACER_TRUST_PROXY", "").lower() in ("1", "true", "yes"):
        forwarded_host = request.headers.get("X-Forwarded-Host", "").split(",")[0].strip() or None
    browser_host = forwarded_host or request.host or NEO4J_SERVER
    if browser_host.startswith("[") and "]" in browser_host:
        return browser_host[1:browser_host.index("]")]
    return browser_host.split(":", 1)[0]


@app.route('/api/neo4j/credentials')
@login_required(role="ANY")
def neo4j_credentials():
    """Return Neo4j connection info for visualization pages (no password in HTML)."""
    _u, _p = get_neo4j_creds()
    if _u is None:
        return jsonify({"error": "Session expired"}), 401
    response = jsonify({
        "server": _browser_neo4j_server(),
        "port": WS_PORT,
        "username": _u,
        "password": _p,
        "case_name": session.get("case", CASE_NAME)
    })
    # Contains a credential: never store it in browser/proxy caches
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


@app.route('/api/neo4j/users')
@login_required(role="ANY")
def neo4j_users():
    """Return list of Neo4j users (SHOW USERS)."""
    try:
        _u, _p = get_neo4j_creds()
        if _u is None:
            return jsonify({"error": "Session expired"}), 401
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        driver = GraphDatabase.driver(neo4j_uri, auth=(_u, _p))
        users = []
        with driver.session(database="system") as s:
            result = s.run("SHOW USERS")
            for record in result:
                row = {"user": record.get("user", "")}
                if "roles" in record.keys():
                    row["roles"] = list(record.get("roles") or [])
                if "suspended" in record.keys():
                    row["suspended"] = record.get("suspended")
                users.append(row)
        driver.close()
        return jsonify(users)
    except Exception as e:
        logger.error("[!] neo4j_users error: {0}".format(str(e)))
        return jsonify({"error": str(e)}), 500


@app.route('/api/neo4j/databases')
@login_required(role="ANY")
def neo4j_databases():
    """Return list of Neo4j databases (SHOW DATABASES)."""
    try:
        _u, _p = get_neo4j_creds()
        if _u is None:
            return jsonify({"error": "Session expired"}), 401
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        driver = GraphDatabase.driver(neo4j_uri, auth=(_u, _p))
        databases = []
        with driver.session(database="system") as s:
            result = s.run("SHOW DATABASES")
            for record in result:
                databases.append(record.get("name", ""))
        driver.close()
        return jsonify(databases)
    except Exception as e:
        logger.error("[!] neo4j_databases error: {0}".format(str(e)))
        return jsonify({"error": str(e)}), 500


@app.route('/api/neo4j/user-privileges')
@login_required(role="ANY")
def neo4j_user_privileges():
    """Return privilege info for all users (SHOW USER X PRIVILEGES)."""
    try:
        _u, _p = get_neo4j_creds()
        if _u is None:
            return jsonify({"error": "Session expired"}), 401
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        driver = GraphDatabase.driver(neo4j_uri, auth=(_u, _p))
        # First get users, then get their privileges
        users = []
        with driver.session(database="system") as s:
            result = s.run("SHOW USERS")
            for record in result:
                users.append(record.get("user", ""))
        privileges = []
        for user in users:
            try:
                with driver.session(database="system") as s:
                    safe_user = _safe_neo4j_identifier(user, "username")
                    result = s.run("SHOW USER " + safe_user + " PRIVILEGES")
                    for record in result:
                        priv = {"user": user}
                        if "graph" in record.keys():
                            priv["graph"] = record.get("graph", "")
                        if "access" in record.keys():
                            priv["access"] = record.get("access", "")
                        privileges.append(priv)
            except Exception:
                pass
        driver.close()
        return jsonify(privileges)
    except Exception as e:
        logger.error("[!] neo4j_user_privileges error: {0}".format(str(e)))
        return jsonify({"error": str(e)}), 500


# Sigma rescan API
@app.route('/sigma_rescan', methods=["POST"])
@login_required(role="ANY")
@http_request_logging
def sigma_rescan():
    """
    Re-scan EVTX files with Sigma rules.
    Request JSON: { 
        "rules_path": "sigma/rules",  (optional, defaults to "sigma")
        "evtx_files": ["file1.evtx", "file2.evtx"]  (optional, defaults to files in upload folder)
    }
    """
    try:
        data = request.get_json() or {}
        rules_path = data.get("rules_path", "sigma")
        evtx_files_input = data.get("evtx_files", [])
        
        # Validate rules_path input type
        if not isinstance(rules_path, str):
            return jsonify({"error": "Invalid rules_path type"}), 400
        
        # Validate and resolve rules path using security helper
        if not rules_path:
            rules_path = "sigma"
        
        # Security: validate relative path with allowed prefixes
        is_valid, error_msg = validate_relative_path(rules_path, allowed_prefixes=['sigma'])
        if not is_valid:
            logger.warning(f"[!] Security: Invalid rules_path rejected: {rules_path} - {error_msg}")
            return jsonify({"error": f"Invalid rules path: {error_msg}"}), 400
        
        full_rules_path = os.path.join(FPATH, rules_path)
        
        # Security: verify path is within allowed directory
        if not is_safe_path(FPATH, rules_path):
            logger.warning(f"[!] Security: Path traversal attempt detected: {rules_path}")
            return jsonify({"error": "Invalid rules path"}), 400
        
        if not os.path.exists(full_rules_path):
            return jsonify({"error": f"Rules path not found: {rules_path}"}), 404
        
        # Determine EVTX files to scan
        upload_dir = os.path.join(FPATH, 'upload')
        sample_dir = os.path.join(FPATH, 'sample')
        evtx_files = []
        
        # Validate evtx_files_input type
        if not isinstance(evtx_files_input, list):
            return jsonify({"error": "evtx_files must be a list"}), 400
        
        if evtx_files_input:
            # Use specified files
            for filename in evtx_files_input:
                # Validate each filename type
                if not isinstance(filename, str):
                    return jsonify({"error": "Invalid filename type"}), 400
                
                # Security: sanitize filename with EVTX type restriction
                safe_filename, error_msg = sanitize_filename(filename, file_type='evtx')
                if safe_filename is None:
                    logger.warning(f"[!] Security: Invalid filename rejected: {filename} - {error_msg}")
                    return jsonify({"error": f"Invalid file name: {error_msg}"}), 400
                
                # Try upload folder first, then sample folder
                filepath = os.path.join(upload_dir, safe_filename)
                if not os.path.exists(filepath):
                    filepath = os.path.join(sample_dir, safe_filename)
                
                # Security: verify final path is within allowed directories
                if os.path.exists(filepath):
                    real_path = os.path.realpath(filepath)
                    if not (real_path.startswith(os.path.realpath(upload_dir) + os.sep) or 
                            real_path.startswith(os.path.realpath(sample_dir) + os.sep)):
                        logger.warning(f"[!] Security: File path traversal attempt: {filename}")
                        return jsonify({"error": f"Invalid file path: {filename}"}), 400
                    evtx_files.append(filepath)
                else:
                    return jsonify({"error": f"File not found: {filename}"}), 404
        else:
            # Scan all EVTX files in upload folder
            if os.path.exists(upload_dir):
                for filename in os.listdir(upload_dir):
                    if filename.lower().endswith('.evtx'):
                        evtx_files.append(os.path.join(upload_dir, filename))
        
        if not evtx_files:
            return jsonify({"error": "No EVTX files found. Please upload EVTX files first."}), 404
        
        # Run Sigma scan
        logger.info(f"[+] Starting Sigma rescan: {len(evtx_files)} files with rules from {rules_path}")
        sigma_results = sigma_scan_evtx(evtx_files, full_rules_path, timezone=0)
        
        # Save results to file
        output_path = FPATH + "/static/" + SIGMA_RESULTS_FILE
        with open(output_path, 'w', encoding='utf8') as f:
            json.dump(sigma_results, f, ensure_ascii=False, indent=2)
        
        logger.info(f"[+] Sigma rescan completed: {len(sigma_results)} detections")
        
        return jsonify({
            "success": True,
            "rules_path": rules_path,
            "files_scanned": len(evtx_files),
            "file_names": [os.path.basename(f) for f in evtx_files],
            "detections": len(sigma_results)
        })
        
    except Exception as e:
        logger.error(f"[!] Sigma rescan error: {str(e)}")
        import traceback
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


# Sigma rescan with uploaded files
@app.route('/sigma_rescan_with_upload', methods=["POST"])
@login_required(role="ANY")
@http_request_logging
def sigma_rescan_with_upload():
    """
    Re-scan EVTX files with Sigma rules uploaded from the client.
    Form data:
        - sigma_files: multipart files (Sigma rule .yml files)
        - evtx_files: JSON string of EVTX filenames to scan
    """
    import tempfile
    import shutil
    
    temp_dir = None
    try:
        # Get uploaded Sigma files
        sigma_files = request.files.getlist('sigma_files')
        evtx_files_json = request.form.get('evtx_files', '[]')
        
        if not sigma_files:
            return jsonify({"error": "No Sigma rule files uploaded"}), 400
        
        # Parse EVTX files list
        try:
            evtx_files_input = json.loads(evtx_files_json)
        except json.JSONDecodeError:
            evtx_files_input = []
        
        # Create temporary directory for uploaded Sigma rules
        temp_dir = tempfile.mkdtemp(prefix='sigma_upload_')
        logger.info(f"[+] Created temporary directory for uploaded Sigma rules: {temp_dir}")
        
        # Save uploaded files to temporary directory
        saved_files = 0
        for sigma_file in sigma_files:
            if sigma_file.filename:
                # Security: sanitize filename
                filename = sigma_file.filename
                # Remove path separators for security
                filename = os.path.basename(filename)
                
                # Only accept .yml and .yaml files
                if not (filename.lower().endswith('.yml') or filename.lower().endswith('.yaml')):
                    continue
                
                # Validate filename doesn't contain dangerous characters
                if '..' in filename or filename.startswith('.'):
                    logger.warning(f"[!] Security: Invalid filename rejected: {filename}")
                    continue
                
                # Save file
                file_path = os.path.join(temp_dir, filename)
                sigma_file.save(file_path)
                saved_files += 1
        
        if saved_files == 0:
            if temp_dir and os.path.exists(temp_dir):
                shutil.rmtree(temp_dir)
            return jsonify({"error": "No valid Sigma rule files (.yml or .yaml) were uploaded"}), 400
        
        logger.info(f"[+] Saved {saved_files} Sigma rule files to temporary directory")
        
        # Determine EVTX files to scan
        upload_dir = os.path.join(FPATH, 'upload')
        sample_dir = os.path.join(FPATH, 'sample')
        evtx_files = []
        
        if evtx_files_input and isinstance(evtx_files_input, list):
            # Use specified files
            for filename in evtx_files_input:
                if not isinstance(filename, str):
                    continue
                
                # Security: sanitize filename with EVTX type restriction
                safe_filename, error_msg = sanitize_filename(filename, file_type='evtx')
                if safe_filename is None:
                    logger.warning(f"[!] Security: Invalid filename rejected: {filename}")
                    continue
                
                # Try upload folder first, then sample folder
                filepath = os.path.join(upload_dir, safe_filename)
                if not os.path.exists(filepath):
                    filepath = os.path.join(sample_dir, safe_filename)
                
                if os.path.exists(filepath):
                    real_path = os.path.realpath(filepath)
                    if (real_path.startswith(os.path.realpath(upload_dir) + os.sep) or 
                        real_path.startswith(os.path.realpath(sample_dir) + os.sep)):
                        evtx_files.append(filepath)
        else:
            # Scan all EVTX files in upload folder
            if os.path.exists(upload_dir):
                for filename in os.listdir(upload_dir):
                    if filename.lower().endswith('.evtx'):
                        evtx_files.append(os.path.join(upload_dir, filename))
        
        if not evtx_files:
            if temp_dir and os.path.exists(temp_dir):
                shutil.rmtree(temp_dir)
            return jsonify({"error": "No EVTX files found. Please upload EVTX files first."}), 404
        
        # Run Sigma scan with uploaded rules
        logger.info(f"[+] Starting Sigma scan: {len(evtx_files)} files with {saved_files} uploaded rules")
        sigma_results = sigma_scan_evtx(evtx_files, temp_dir, timezone=0)
        
        # Save results to file
        output_path = FPATH + "/static/" + SIGMA_RESULTS_FILE
        with open(output_path, 'w', encoding='utf8') as f:
            json.dump(sigma_results, f, ensure_ascii=False, indent=2)
        
        logger.info(f"[+] Sigma scan completed: {len(sigma_results)} detections")
        
        # Cleanup temporary directory
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir)
            logger.info(f"[+] Cleaned up temporary Sigma rules directory")
        
        return jsonify({
            "success": True,
            "rules_uploaded": saved_files,
            "files_scanned": len(evtx_files),
            "file_names": [os.path.basename(f) for f in evtx_files],
            "detections": len(sigma_results)
        })
        
    except Exception as e:
        logger.error(f"[!] Sigma rescan with upload error: {str(e)}")
        import traceback
        traceback.print_exc()
        
        # Cleanup on error
        if temp_dir and os.path.exists(temp_dir):
            try:
                shutil.rmtree(temp_dir)
            except:
                pass
        
        return jsonify({"error": str(e)}), 500


# List available EVTX files
@app.route('/sigma_files')
@login_required(role="ANY")
def sigma_files():
    """Return list of available EVTX files in upload folder"""
    files = []
    upload_dir = os.path.join(FPATH, 'upload')
    
    if os.path.exists(upload_dir):
        for filename in sorted(os.listdir(upload_dir)):
            filepath = os.path.join(upload_dir, filename)
            if os.path.isfile(filepath) and filename.lower().endswith('.evtx'):
                # Get file size
                size = os.path.getsize(filepath)
                size_str = f"{size / 1024 / 1024:.1f} MB" if size > 1024*1024 else f"{size / 1024:.1f} KB"
                files.append({
                    "name": filename,
                    "size": size_str,
                    "path": filename
                })
    
    return jsonify(files)


# List available Sigma rule folders
@app.route('/sigma_folders')
@login_required(role="ANY")
def sigma_folders():
    """Return list of available Sigma rule folders"""
    folders = []
    sigma_base = os.path.join(FPATH, 'sigma')
    
    if os.path.exists(sigma_base):
        # Add root sigma folder
        folders.append({"path": "sigma", "name": "sigma (default)"})
        
        # Add subfolders
        for item in sorted(os.listdir(sigma_base)):
            item_path = os.path.join(sigma_base, item)
            if os.path.isdir(item_path) and not item.startswith('.'):
                folders.append({"path": f"sigma/{item}", "name": f"sigma/{item}"})
                
                # Add second level folders (e.g., sigma/rules/windows)
                for subitem in sorted(os.listdir(item_path)):
                    subitem_path = os.path.join(item_path, subitem)
                    if os.path.isdir(subitem_path) and not subitem.startswith('.'):
                        folders.append({"path": f"sigma/{item}/{subitem}", "name": f"sigma/{item}/{subitem}"})
    
    return jsonify(folders)


# Web application upload
@app.route("/upload", methods=["POST"])
@login_required(role="ANY")
@http_request_logging
def do_upload():
    UPLOAD_DIR = os.path.join(FPATH, 'upload')
    filelist = []

    if os.path.exists(UPLOAD_DIR) is False:
        os.makedirs(UPLOAD_DIR)
        logger.info("[+] make upload folder {0}.".format(UPLOAD_DIR))

    def _reject(reason):
        logger.warning("[!] Upload rejected: %s", reason)
        for saved in filelist:
            try:
                os.remove(saved)
            except OSError:
                logger.warning("[!] Could not remove rejected upload %s.", os.path.basename(saved))
        return "FAIL"

    try:
        _up_user, _up_pass = get_neo4j_creds()
        if _up_user is None:
            return _reject("Neo4j credentials expired, log in again.")
        timezone = request.form["timezone"]
        logtype = request.form["logtype"]
        addlog = request.form["addlog"]
        sigmascan = request.form["sigmascan"]
        casename = request.form["casename"]
        
        # Generate unique timestamp for this upload batch
        from datetime import datetime
        upload_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        for i in range(0, len(request.files)):
            loadfile = "file" + str(i)
            file = request.files[loadfile]
            if file and file.filename:
                # Create unique filename: timestamp_index.ext
                if "EVTX" in logtype:
                    unique_filename = f"{upload_timestamp}_{i:02d}.evtx"
                    filename = os.path.join(UPLOAD_DIR, unique_filename)
                elif "XML" in logtype:
                    unique_filename = f"{upload_timestamp}_{i:02d}.xml"
                    filename = os.path.join(UPLOAD_DIR, unique_filename)
                else:
                    continue
                file.save(filename)
                filelist.append(filename)
                logger.info(f"[+] Uploaded file saved as: {unique_filename}")
                
        if not filelist:
            return _reject("no file received.")
        if "EVTX" in logtype:
            logoption = "-e"
        elif "XML" in logtype:
            logoption = "-x"
        else:
            return _reject("unsupported log type.")
        if not is_valid_timezone(timezone):
            return _reject("invalid time zone value.")
        if addlog == "true":
            add_option = "--add"
        else:
            add_option = "--delete"
        if sigmascan == "true":
            sigma_option = ["--sigma"]
        else:
            sigma_option = []
        if not re.search(r"\A[0-9a-zA-Z]{2,20}\Z", casename):
            return _reject("invalid case name.")

        log_file = os.path.join(FPATH, "static", "logontracer.log")
        if os.path.exists(log_file):
            os.remove(log_file)

        # The Neo4j password goes through the environment, not argv:
        # /proc/<pid>/cmdline is readable by every local user, environ only by the owner.
        parse_command = [sys.executable, os.path.join(FPATH, "logontracer.py"),
                         add_option, "--case", casename, "-z", timezone,
                         logoption] + filelist + sigma_option + [
                         "-s", NEO4J_SERVER,
                         "-u", _up_user]
        with open(log_file, "w") as lf:
            # cwd=FPATH: config/logging.yml uses paths relative to the project folder.
            # -u: unbuffered, so progress reaches the log (and the UI) as it happens.
            subprocess.Popen([parse_command[0], "-u"] + parse_command[1:],
                             stdout=lf, stderr=subprocess.STDOUT,
                             env=_child_env(_up_pass), cwd=FPATH)
        logger.info("[+] Parser started for case %s (%d file(s)).", casename, len(filelist))
        return "SUCCESS"

    except Exception:
        logger.exception("[!] Upload processing failed.")
        return _reject("internal error (see traceback above).")


# Load from Elasticsearch
@app.route("/esload", methods=["POST"])
@login_required(role="ANY")
@http_request_logging
def es_load():
    try:
        fromdatetime = request.form["fromdatetime"]
        todatetime = request.form["todatetime"]
        timezone = request.form["timezone"]
        es_server = request.form["es_server"]
        addlog = request.form["addlog"]
        casename = request.form["casename"]
        addes = request.form["addes"]

        from_option = []
        if fromdatetime != "false":
            try:
                datetime.datetime.strptime(fromdatetime, "%Y-%m-%dT%H:%M:%S")
                from_option = ["-f", fromdatetime]
            except:
                return "FAIL"

        to_option = []
        if todatetime != "false":
            try:
                datetime.datetime.strptime(todatetime, "%Y-%m-%dT%H:%M:%S")
                to_option = ["-t", todatetime]
            except:
                return "FAIL"

        es_ip, _, es_port = es_server.rpartition(":")
        if (re.search(IPv4_PATTERN, es_ip) or es_ip == "localhost") and re.search(r"\A\d{2,5}\Z", es_port):
            es_server_option = ["--es-server", es_server]
        else:
            return "FAIL"

        if not is_valid_timezone(timezone):
            return "FAIL"

        if addlog == "true":
            log_option = "--add"
        else:
            log_option = "--delete"

        if addes == "true":
            es_option = ["--postes"]
        else:
            es_option = []

        if not re.search(r"\A[0-9a-zA-Z]{2,20}\Z", casename):
            return _reject("invalid case name.")

        log_file = os.path.join(FPATH, "static", "logontracer.log")
        if os.path.exists(log_file):
            os.remove(log_file)

        _es_user, _es_pass = get_neo4j_creds()
        if _es_user is None:
            return "FAIL"
        parse_command = [sys.executable, os.path.join(FPATH, "logontracer.py"),
                         "--es", log_option] + es_option + [
                         "--case", casename, "-z", timezone
                         ] + from_option + to_option + es_server_option + [
                         "-s", NEO4J_SERVER,
                         "-u", _es_user,
                         "--es-index", ES_INDEX,
                         "--es-prefix", ES_PREFIX]
        with open(log_file, "w") as lf:
            subprocess.Popen([parse_command[0], "-u"] + parse_command[1:],
                             stdout=lf, stderr=subprocess.STDOUT,
                             env=_child_env(_es_pass), cwd=FPATH)
        return "SUCCESS"

    except Exception:
        logger.exception("[!] Elasticsearch import failed.")
        return "FAIL"


@app.route("/favicon.ico")
def favicon():
    return app.send_static_file("favicon.ico")


# AI Analysis API Endpoints
@app.route("/api/analyze-security-pattern", methods=["POST"])
@limiter.limit("20 per minute; 120 per hour")
@login_required(role="ANY")
def analyze_security_pattern():
    """AI-powered security pattern analysis"""
    try:
        from intelligence.analysis_engine import SecurityAnalysisEngine
        if _json_request_too_large():
            return jsonify({
                "success": False,
                "error": f"AI analysis payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB"
            }), 413

        data = request.get_json()
        if not data:
            return jsonify({"success": False, "error": "No data provided"}), 400
        if _json_request_too_large(data):
            return jsonify({
                "success": False,
                "error": f"AI analysis payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB"
            }), 413
        
        query_type = data.get('query_type', 'general_analysis')
        analysis_data = data.get('analysis_data', {})
        graph_stats = data.get('graph_stats', {})
        
        # Initialize AI analysis engine
        engine = SecurityAnalysisEngine()
        
        # Run async analysis
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            analysis_result = loop.run_until_complete(
                engine.analyze_query_results(query_type, analysis_data, graph_stats)
            )
        finally:
            loop.close()
        
        return jsonify({
            "success": True,
            "analysis": analysis_result
        })
        
    except Exception as e:
        logger.error(f"AI analysis error: {str(e)}")
        return jsonify({
            "success": False,
            "error": f"Analysis failed: {str(e)}"
        }), 500


@app.route("/api/ai-status", methods=["GET"])
@login_required(role="ANY")
def ai_status():
    """Get AI analysis engine status"""
    try:
        from intelligence.analysis_engine import SecurityAnalysisEngine
        
        engine = SecurityAnalysisEngine()
        status = engine.get_status()
        
        return jsonify({
            "success": True,
            "status": status
        })
        
    except Exception as e:
        logger.error(f"AI status check error: {str(e)}")
        return jsonify({
            "success": False,
            "error": f"Status check failed: {str(e)}"
        }), 500


# LLM Agent API Endpoints
@app.route("/api/ai/agent-detect", methods=["POST"])
@limiter.limit("5 per minute; 30 per hour")
@login_required(role="ANY")
def ai_agent_detect():
    """Start autonomous threat detection and return a progress job id."""
    try:
        if _json_request_too_large():
            return jsonify({"success": False, "error": f"AI agent payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB"}), 413
        data = request.get_json(silent=True) or {}
        if _json_request_too_large(data):
            return jsonify({"success": False, "error": f"AI agent payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB"}), 413
        initial_context = _bounded_text(
            data.get("context", "Detect suspicious logon behavior in Active Directory"),
            HITL_MAX_CONTEXT_CHARS
        )

        _agent_user, _agent_pass = get_neo4j_creds()
        if _agent_user is None:
            return jsonify({"success": False, "error": "Session expired. Please log in again."}), 401

        neo4j_uri = f"bolt://{NEO4J_SERVER}:{WS_PORT}"
        database = session.get('case', CASE_NAME)
        job_id = _create_agent_job(_hitl_owner_key(), initial_context)
        worker = threading.Thread(
            target=_run_agent_job,
            args=(job_id, initial_context, neo4j_uri, _agent_user, _agent_pass, database),
            daemon=True
        )
        worker.start()

        return jsonify({
            "success": True,
            "job_id": job_id,
            "status": "running",
            "investigation_completed": False,
            "iterations_run": 0,
            "threats_discovered": 0,
            "investigation_history": [],
            "discovered_threats": []
        }), 202
        
    except Exception as e:
        logger.error(f"Agent detection error: {str(e)}")
        return jsonify({
            'success': False,
            'error': str(e),
            'investigation_completed': False,
            'threats_discovered': 0
        }), 500


@app.route("/api/ai/agent-detect/<job_id>", methods=["GET"])
@limiter.limit("120 per minute")
@login_required(role="ANY")
def ai_agent_detect_progress(job_id):
    """Return the latest autonomous detection snapshot for incremental UI updates."""
    entry = _get_agent_job(_bounded_text(job_id, 128))
    if not entry:
        return jsonify({"success": False, "error": "Invalid or expired agent job."}), 404
    return jsonify(_agent_job_response(job_id, entry))


@app.route("/api/ai/agent-step", methods=["POST"])
@limiter.limit("20 per minute; 120 per hour")
@login_required(role="ANY")
def ai_agent_step():
    """Run one analyst-in-the-loop LLM Agent investigation step"""
    try:
        from intelligence.agent_engine import LLMDetectionAgent

        if _json_request_too_large():
            return jsonify({"success": False, "error": f"AI agent payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB"}), 413
        data = request.get_json(silent=True) or {}
        if _json_request_too_large(data):
            return jsonify({"success": False, "error": f"AI agent payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB"}), 413
        hitl_session_id = _bounded_text(data.get("hitl_session_id"), 128)
        raw_context = data.get("context") if "context" in data else None
        incoming_context = _bounded_text(raw_context, HITL_MAX_CONTEXT_CHARS) if raw_context is not None else ""
        incoming_feedback = _sanitize_hitl_feedback(data.get("analyst_feedback"))

        _agent_user, _agent_pass = get_neo4j_creds()
        if _agent_user is None:
            return jsonify({"success": False, "error": "Session expired. Please log in again."}), 401

        with _hitl_cache_lock:
            _cleanup_hitl_sessions()
            if hitl_session_id:
                hitl_entry = _hitl_cache.get(hitl_session_id)
                if not hitl_entry or hitl_entry.get("owner") != _hitl_owner_key():
                    return jsonify({"success": False, "error": "Invalid or expired HITL session."}), 404
                hitl_entry["expires"] = utc_now() + HITL_SESSION_TTL
            else:
                initial_context = incoming_context or "Detect suspicious logon behavior in Active Directory"
                hitl_session_id, hitl_entry = _create_hitl_session(initial_context)

            current_analyst_feedback = [incoming_feedback] if incoming_feedback else []
            step_context = ""

            if incoming_feedback:
                hitl_entry["analyst_feedback"].append(incoming_feedback)
                hitl_entry["analyst_feedback"] = hitl_entry["analyst_feedback"][-HITL_MAX_HISTORY_STEPS:]

            if incoming_context:
                step_context = incoming_context
                if not incoming_feedback or incoming_feedback.get("next_step_decision") != "override":
                    hitl_entry["context"] = incoming_context

            investigation_context = step_context or hitl_entry["context"]
            iteration = int(hitl_entry.get("iteration", 0) or 0)
            investigation_history = list(hitl_entry.get("investigation_history", []))[-HITL_MAX_HISTORY_STEPS:]
            discovered_threats = list(hitl_entry.get("discovered_threats", []))[-HITL_MAX_HISTORY_STEPS:]
            analyst_feedback = list(hitl_entry.get("analyst_feedback", []))[-HITL_MAX_HISTORY_STEPS:]

        neo4j_uri = f"bolt://{NEO4J_SERVER}:{WS_PORT}"
        agent = LLMDetectionAgent(neo4j_uri, _agent_user, _agent_pass, session.get('case', CASE_NAME))
        agent.investigation_history = investigation_history
        agent.discovered_threats = discovered_threats

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            result = loop.run_until_complete(
                agent.run_detection_step(
                    investigation_context,
                    iteration,
                    analyst_feedback,
                    current_analyst_feedback
                )
            )
        finally:
            loop.close()

        result["hitl_session_id"] = hitl_session_id
        result["analyst_feedback"] = analyst_feedback

        with _hitl_cache_lock:
            hitl_entry = _hitl_cache.get(hitl_session_id)
            if hitl_entry and hitl_entry.get("owner") == _hitl_owner_key():
                hitl_entry["investigation_history"] = result.get("investigation_history", [])[-HITL_MAX_HISTORY_STEPS:]
                hitl_entry["discovered_threats"] = result.get("discovered_threats", [])[-HITL_MAX_HISTORY_STEPS:]
                hitl_entry["analyst_feedback"] = analyst_feedback[-HITL_MAX_HISTORY_STEPS:]
                hitl_entry["iteration"] = int(result.get("next_iteration", len(hitl_entry["investigation_history"])) or 0)
                hitl_entry["max_iterations"] = result.get("max_iterations")
                hitl_entry["expires"] = utc_now() + HITL_SESSION_TTL

        return jsonify(result)

    except Exception as e:
        logger.error(f"Agent HITL step error: {str(e)}")
        return jsonify({
            'success': False,
            'error': str(e),
            'analyst_in_loop': True
        }), 500


@app.route("/api/ai/agent-finalize", methods=["POST"])
@limiter.limit("10 per minute; 60 per hour")
@login_required(role="ANY")
def ai_agent_finalize():
    """Generate a final report for an analyst-in-the-loop investigation"""
    try:
        from intelligence.agent_engine import LLMDetectionAgent

        if _json_request_too_large():
            return jsonify({"success": False, "error": f"AI finalize payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB"}), 413
        data = request.get_json(silent=True) or {}
        if _json_request_too_large(data):
            return jsonify({"success": False, "error": f"AI finalize payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB"}), 413
        hitl_session_id = _bounded_text(data.get("hitl_session_id"), 128)
        incoming_feedback = _sanitize_hitl_feedback(data.get("analyst_feedback"))
        completion_reason = _bounded_text(data.get("completion_reason", "analyst_requested_stop"), 80)
        if completion_reason not in {"analyst_requested_stop", "max_iterations_reached", "completed"}:
            completion_reason = "analyst_requested_stop"

        _agent_user, _agent_pass = get_neo4j_creds()
        if _agent_user is None:
            return jsonify({"success": False, "error": "Session expired. Please log in again."}), 401
        if not hitl_session_id:
            return jsonify({"success": False, "error": "Missing HITL session id."}), 400

        with _hitl_cache_lock:
            _cleanup_hitl_sessions()
            hitl_entry = _hitl_cache.get(hitl_session_id)
            if not hitl_entry or hitl_entry.get("owner") != _hitl_owner_key():
                return jsonify({"success": False, "error": "Invalid or expired HITL session."}), 404

            if incoming_feedback:
                hitl_entry["analyst_feedback"].append(incoming_feedback)
                hitl_entry["analyst_feedback"] = hitl_entry["analyst_feedback"][-HITL_MAX_HISTORY_STEPS:]

            investigation_history = list(hitl_entry.get("investigation_history", []))[-HITL_MAX_HISTORY_STEPS:]
            discovered_threats = list(hitl_entry.get("discovered_threats", []))[-HITL_MAX_HISTORY_STEPS:]
            analyst_feedback = list(hitl_entry.get("analyst_feedback", []))[-HITL_MAX_HISTORY_STEPS:]

        neo4j_uri = f"bolt://{NEO4J_SERVER}:{WS_PORT}"
        agent = LLMDetectionAgent(neo4j_uri, _agent_user, _agent_pass, session.get('case', CASE_NAME))
        agent.investigation_history = investigation_history
        agent.discovered_threats = discovered_threats

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            result = loop.run_until_complete(
                agent.generate_final_report_from_state(analyst_feedback, completion_reason)
            )
        finally:
            loop.close()

        result["hitl_session_id"] = hitl_session_id
        _drop_hitl_session(hitl_session_id)

        return jsonify(result)

    except Exception as e:
        logger.error(f"Agent HITL finalize error: {str(e)}")
        return jsonify({
            'success': False,
            'error': str(e),
            'analyst_in_loop': True,
            'investigation_completed': False
        }), 500


@app.route("/api/ai/agent-status", methods=["GET"])
@login_required(role="ANY")
def ai_agent_status():
    """Get LLM Agent status"""
    try:
        from intelligence.agent_engine import LLMDetectionAgent
        
        _agent_user, _agent_pass = get_neo4j_creds()
        if _agent_user is None:
            return jsonify({"success": False, "error": "Session expired. Please log in again."}), 401

        # Check agent configuration
        neo4j_uri = f"bolt://{NEO4J_SERVER}:{WS_PORT}"
        agent = LLMDetectionAgent(neo4j_uri, _agent_user, _agent_pass, session.get('case', CASE_NAME))
        
        return jsonify({
            'success': True,
            'max_iterations': agent.max_iterations,
            'provider': agent.config.provider if agent.is_enabled else None,
            'model': agent.config.model if agent.is_enabled else None,
            'base_url': agent.config.base_url if agent.is_enabled and agent.config.provider == 'ollama' else None
        })
        
    except Exception as e:
        logger.error(f"Agent status error: {str(e)}")
        return jsonify({
            'success': False,
            'error': str(e),
        }), 500


@app.route("/api/ai/generate-sigma-rules", methods=["POST"])
@limiter.limit("10 per minute; 60 per hour")
@login_required(role="ANY")
def ai_generate_sigma_rules():
    """Generate Sigma rules from AI Analysis results"""
    try:
        from intelligence.llm_client_factory import create_llm_client
        from intelligence.llm_config import get_llm_config, validate_config
        if _json_request_too_large():
            return jsonify({
                'success': False,
                'message': f'AI Sigma generation payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB',
                'sigma_rules': []
            }), 413

        data = request.get_json()
        
        if not data:
            return jsonify({
                'success': False,
                'message': 'No analysis result provided',
                'sigma_rules': []
            }), 400
        if _json_request_too_large(data):
            return jsonify({
                'success': False,
                'message': f'AI Sigma generation payload exceeds {AI_MAX_JSON_BYTES // 1024 // 1024} MB',
                'sigma_rules': []
            }), 413
        
        analysis_result = data.get('analysis_result', {})
        
        if not analysis_result:
            return jsonify({
                'success': False,
                'message': 'Empty analysis result',
                'sigma_rules': []
            }), 400
        
        # Check risk level - look in multiple locations
        risk_level = (
            analysis_result.get('overall_risk_level') or 
            analysis_result.get('risk_level') or 
            analysis_result.get('final_report', {}).get('overall_risk_level') or
            'low'
        )
        
        if risk_level.lower() not in ['high', 'critical']:
            return jsonify({
                'success': False,
                'message': f'Sigma rule generation requires High or Critical risk level. Current level: {risk_level}',
                'sigma_rules': []
            }), 400
        
        # Initialize configured LLM client
        from intelligence.llm_config import get_llm_config, validate_config
        
        config = get_llm_config()
        if not validate_config(config):
            return jsonify({
                'success': False,
                'message': 'AI Analysis is not enabled. Please configure OpenAI or Ollama settings.',
                'sigma_rules': []
            }), 400
        
        client = create_llm_client(config)
        if client is None:
            return jsonify({
                'success': False,
                'message': f'Unsupported LLM provider: {config.provider}',
                'sigma_rules': []
            }), 400
        
        # Generate Sigma rules (async)
        async def generate():
            return await client.generate_sigma_rules(analysis_result)
        
        result = asyncio.run(generate())
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Sigma rule generation error: {str(e)}")
        return jsonify({
            'success': False,
            'message': f'Error: {str(e)}',
            'sigma_rules': []
        }), 500


# Calculate ChangeFinder
def adetection(counts, users, starttime, tohours):
    import numpy as np
    import changefinder
    
    import pandas as pd

    count_array = np.zeros((5, len(users), tohours + 1))
    count_all_array = []
    result_array = []
    cfdetect = {}
    # Vectorised fill (was iterrows + users.index(), O(rows * users)). counts has one row per
    # (hour, eventid, user), so plain assignment gives the same array as before.
    layer_of = {4624: 0, 4625: 1, 4768: 2, 4769: 3, 4776: 4}
    if len(counts):
        user_row = {user: i for i, user in enumerate(users)}
        layers = counts["eventid"].map(lambda e: layer_of.get(int(e), -1)).to_numpy()
        keep = layers >= 0
        hours = pd.to_datetime(counts["dates"], format="%Y-%m-%d %H:%M:%S")
        columns = ((hours - pd.Timestamp(starttime)).dt.total_seconds() / 3600).astype("int64").to_numpy()
        rows = counts["username"].map(user_row).to_numpy()
        count_array[layers[keep], rows[keep].astype("int64"), columns[keep]] = counts["count"].to_numpy(dtype="float64")[keep]

    # count_average = count_array.mean(axis=0)
    count_sum = np.sum(count_array, axis=0)
    count_average = count_sum.mean(axis=0)
    num = 0
    for udata in count_sum:
        cf = changefinder.ChangeFinder(r=0.04, order=1, smooth=5)
        ret = []
        for i in count_average:
            cf.update(i)

        for i in udata:
            score = cf.update(i)
            # changefinder >= 0.5 returns (score, predict); older versions return the score only
            if isinstance(score, tuple):
                score = score[0]
            ret.append(round(float(score), 2))
        result_array.append(ret)

        cfdetect[users[num]] = max(ret)

        count_all_array.append(udata.tolist())
        for var in range(0, 5):
            con = []
            for i in range(0, tohours + 1):
                con.append(count_array[var, num, i])
            count_all_array.append(con)
        num += 1

    return count_all_array, result_array, cfdetect


# Calculate PageRank
def pagerank(event_set, admins, hmm, cf, ntml, flagged=None):
    """
    Weighted PageRank over the bipartite (IP/host)-(user) graph.

    Edges are built by exact node equality. The previous implementation used
    substring matching ("10.0.0.1" in "10.0.0.12", "ana@" in "joana@"), which
    created edges between unrelated nodes, and was O(nodes * events).
    """
    flagged = flagged or set()
    graph = {}
    for ip, user in zip(event_set["ipaddress"], event_set["username"]):
        graph.setdefault(ip, []).append(user)
        graph.setdefault(user, []).append(ip)

    npages = len(graph)
    if npages == 0:
        return {}

    numloops = 30
    ranks = {}
    d = {}

    # Calc damping factor and initial value
    for page in graph:
        if page in admins:
            df = 0.6
        elif page[-1:] == "@":
            df = 0.85
        else:
            df = 0.8
        if page in hmm:
            df -= 0.2
        if page in ntml:
            df -= 0.1
        if page in flagged:
            df -= 0.1
        if page in cf:
            df -= cf[page] / 200

        d[page] = df
        ranks[page] = 1.0 / npages

    # The graph is undirected, so the nodes linking to "page" are its neighbours.
    neighbours = {page: set(links) for page, links in graph.items()}
    out_degree = {page: len(links) for page, links in graph.items()}

    for _ in range(numloops):
        newranks = {}
        for page in graph:
            newrank = (1 - d[page]) / npages
            for node in neighbours[page]:
                newrank += d[node] * ranks[node] / out_degree[node]
            newranks[page] = newrank
        ranks = newranks

    max_v = max(ranks.values())
    min_v = min(ranks.values())
    spread = max_v - min_v
    if spread == 0:
        return {key: 0.0 for key in ranks}
    return {key: (value - min_v) / spread for key, value in ranks.items()}


HMM_SYMBOLS = {4776: 0, 4768: 1, 4769: 2, 4624: 3, 4625: 4}


def _hmm_sequences(frame, users):
    """
    Per-day event sequences of each (user, host), in the order the previous day-by-day loop produced
    them (day ascending, users in username_set order, hosts sorted), rows in frame order.

    One groupby replaces filtering the whole frame for every day x user x host. All days present
    in the frame are used: the previous loop stopped at the first day without events, so after a
    weekend or a gap in the log the following days were never analysed.
    """
    if not len(frame):
        return []
    user_pos = {user: i for i, user in enumerate(users)}
    grouped = frame.assign(_day=frame["date"].str.slice(0, 10)).groupby(["_day", "user", "host"], sort=False)["id"]
    sequences = []
    for (day, user, host), ids in grouped:
        if user in user_pos:
            sequences.append(((day, user_pos[user], host), user, ids.to_numpy()))
    sequences.sort(key=lambda item: item[0])
    return [(user, ids) for _, user, ids in sequences]


# Calculate Hidden Markov Model
def decodehmm(frame, users, stime):
    import numpy as np
    import joblib

    detect_hmm = []
    model = joblib.load(FPATH + "/model/hmm.pkl")

    seq_users = []
    lengths = []
    symbols = []
    for user, ids in _hmm_sequences(frame, users):
        udata = [HMM_SYMBOLS[int(i)] for i in ids if int(i) in HMM_SYMBOLS]
        if len(udata) > 2:
            seq_users.append(user)
            lengths.append(len(udata))
            symbols.extend(udata)
    if not lengths:
        return detect_hmm

    # One predict call for all sequences: with lengths, hmmlearn decodes each sequence on its own,
    # the same as one call per sequence.
    states = model.predict(np.array([symbols], dtype="int").T, lengths)
    offset = 0
    for user, length in zip(seq_users, lengths):
        if np.unique(states[offset:offset + length]).shape[0] == 2 and user not in detect_hmm:
            detect_hmm.append(user)
        offset += length

    return detect_hmm


# Learning Hidden Markov Model
def learnhmm(frame, users, stime):
    import numpy as np
    from hmmlearn import hmm
    import joblib

    lengths = []
    chunks = []
    # start_probability = np.array([0.52, 0.37, 0.11])
    emission_probability = np.array([[0.09,   0.05,   0.35,   0.51],
                                     [0.0003, 0.0004, 0.0003, 0.999],
                                     [0.0003, 0.0004, 0.0003, 0.999]])
    for _user, ids in _hmm_sequences(frame, users):
        udata = np.asarray(ids, dtype="float64")
        if udata.shape[0] > 2:
            chunks.append(udata)
            lengths.append(udata.shape[0])
    data_array = np.concatenate(chunks) if chunks else np.array([])

    data_array[data_array == 4776] = 0
    data_array[data_array == 4768] = 1
    data_array[data_array == 4769] = 2
    data_array[data_array == 4624] = 3
    data_array[data_array == 4625] = 4
    # model = hmm.GaussianHMM(n_components=3, covariance_type="full", n_iter=10000)
    model = hmm.CategoricalHMM(n_components=3, n_iter=10000)
    # model.startprob_ = start_probability
    model.emissionprob_ = emission_probability
    model.fit(np.array([data_array], dtype="int").T, lengths)
    joblib.dump(model, FPATH + "/model/hmm.pkl")


# Post to Elastic Search cluster
def post_es(index, es, doc):
    es.index(index=index, body=doc)


# Create mattings to Elastic Search
def create_map(es, index):
    with open(FPATH + "/es-index/" + index + ".json", "r") as f:
        body = f.read()
    es.indices.create(index=index, body=body)


def to_lxml(record_xml):
    from lxml import etree
    
    rep_xml = record_xml.replace("xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"", "")
    fin_xml = rep_xml.encode("utf-8")
    parser = etree.XMLParser(resolve_entities=False)
    return etree.fromstring(fin_xml, parser)


EVTX_FILE_HEADER_SIZE = 0x1000
EVTX_CHUNK_SIZE = 0x10000
EVTX_CHUNK_SIGNATURE = b"ElfChnk\x00"
# Smallest possible event record is 24 bytes, so a 64 KiB chunk cannot hold more than this.
EVTX_MAX_RECORDS_PER_CHUNK = EVTX_CHUNK_SIZE // 24


def evtx_record_count(filename):
    """
    Number of event records in an EVTX file, read from the chunk headers
    (first/last event record number at offsets 8 and 16). Constant memory, reads ~24 bytes per 64 KiB.
    Chunks with an invalid or inconsistent header (e.g. the chunk being written when the log was copied)
    are skipped, so the result is used only for progress display.
    """
    import struct
    total = 0
    with open(filename, "rb") as fh:
        offset = EVTX_FILE_HEADER_SIZE
        while True:
            fh.seek(offset)
            header = fh.read(24)
            if len(header) < 24:
                break
            if header[:8] == EVTX_CHUNK_SIGNATURE:
                first, last = struct.unpack_from("<QQ", header, 8)
                count = last - first + 1
                if 0 < count <= EVTX_MAX_RECORDS_PER_CHUNK:
                    total += count
            offset += EVTX_CHUNK_SIZE
    return total


_RAW_EVENTID = re.compile(r"<EventID[^>]*>\s*(\d+)\s*</EventID>")


def _raw_event_id(raw):
    """EventID read from the raw record XML without building a tree (None if absent)."""
    match = _RAW_EVENTID.search(raw)
    return int(match.group(1)) if match else None


def xml_records(filename, wanted_ids=None):
    """
    Yield (node, err, eventid) for every record.

    With wanted_ids, records whose EventID is not in the set are yielded as (None, None, eventid)
    without building an lxml tree: in a DC Security log most records (4634, 4663, 5156, ...) are
    never used, and parsing them dominated the import time.
    Records whose XML cannot be parsed are yielded as (raw, err, eventid).
    """
    from evtx import PyEvtxParser
    from lxml import etree

    if args.evtx:
        with open(filename, "rb") as evtx:
            # One thread: since evtx 0.15 the default (0) parses with one thread per core and record
            # order is only guaranteed with a single thread. Detections and --todate rely on order,
            # and the Rust side is not the bottleneck.
            parser = PyEvtxParser(evtx, number_of_threads=1)
            for record in parser.records():
                raw = record["data"]
                eid = _raw_event_id(raw)
                if wanted_ids is not None and eid is not None and eid not in wanted_ids:
                    yield None, None, eid
                    continue
                try:
                    yield to_lxml(raw), None, eid
                except etree.XMLSyntaxError as e:
                    yield raw, e, eid

    if args.xmls:
        parts = []
        with open(filename, 'r') as fx:
            for line in fx:
                parts.append(line.replace("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>", "").replace("</Events>", "").replace("<Events>", ""))
        xdata = "".join(parts)
        del parts
        xml_list = re.split("<Event xmlns=[\'\"]http://schemas.microsoft.com/win/2004/08/events/event[\'\"]>", xdata)
        del xdata
        for xml in xml_list:
            if xml.startswith("<System>"):
                eid = _raw_event_id(xml)
                if wanted_ids is not None and eid is not None and eid not in wanted_ids:
                    yield None, None, eid
                    continue
                try:
                    yield to_lxml("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\" ?><Event>" + xml), None, eid
                except etree.XMLSyntaxError as e:
                    yield xml, e, eid


def convert_logtime(logtime, tzone):
    tzless = re.sub(r'[^0-9-:\s]', ' ', logtime.split(".")[0]).strip()
    try:
        return datetime.datetime.strptime(tzless, "%Y-%m-%d %H:%M:%S") + datetime.timedelta(hours=tzone)
    except:
        return datetime.datetime.strptime(tzless, "%Y-%m-%dT%H:%M:%S") + datetime.timedelta(hours=tzone)


def _safe_neo4j_identifier(value, label="identifier"):
    """
    Validate and backtick-quote a Neo4j identifier (database name, username, role).
    Raises ValueError if the value is not a safe identifier.
    """
    if not value or not isinstance(value, str):
        raise ValueError(f"Invalid {label}: empty or wrong type")
    if len(value) > 50:
        raise ValueError(f"Invalid {label}: too long (max 50)")
    if not NEO4J_IDENTIFIER_PATTERN.match(value):
        raise ValueError(f"Invalid {label}: only alphanumeric and underscore allowed")
    # Backtick-quote the identifier
    return "`" + value + "`"


# Check Neo4j edition
def check_neo4j_enterprise(driver):
    """
    Check if Neo4j is Enterprise edition
    Returns True if Enterprise, False if Community
    """
    try:
        with driver.session(database="system") as session:
            result = session.run("CALL dbms.components() YIELD name, edition")
            service_info = result.single()
            if service_info:
                edition = service_info.get("edition", "").lower()
                return "enterprise" in edition
            return False
    except Exception as e:
        logger.warning("[!] Could not determine Neo4j edition: {0}. Assuming Community edition.".format(str(e)))
        return False


# Create database for neo4j
def create_database(driver, database):
    from neo4j.exceptions import ClientError

    try:
        safe_db = _safe_neo4j_identifier(database, "database name")
    except ValueError as e:
        logger.error("[!] Invalid database name: {0}".format(str(e)))
        return "neo4j"

    try:
        with driver.session(database="system") as system:
            system.run("CREATE DATABASE " + safe_db + ";")
        logger.info("[+] Created database {0}.".format(database))
    except ClientError as e:
        if "Database already exists" in str(e):
            logger.info("[+] Use database {0}.".format(database))
        elif "Unsupported administration command" in str(e):
            logger.info("[+] Can't create database. This feature is in Neo4j Enterprise.")
            database = "neo4j"
    except:
        database = "neo4j"

    return database


# Delete database for neo4j
def delete_database(driver, database):
    from neo4j.exceptions import ClientError

    try:
        safe_db = _safe_neo4j_identifier(database, "database name")
    except ValueError as e:
        logger.error("[!] Invalid database name: {0}".format(str(e)))
        return

    try:
        with driver.session(database="system") as system:
            system.run("DROP DATABASE " + safe_db + ";")
        logger.info("[+] Delete database {0}.".format(database))
    except ClientError as e:
        if "Database does not exist" in str(e):
            logger.error("[!] Database does not exist {0}.".format(database))
        elif "Unsupported administration command" in str(e):
            logger.error("[!] Can't delete database. This feature is in Neo4j Enterprise.")
        else:
            logger.error(str(e))


# Create user for neo4j
def create_neo4j_user(driver, username, password, role):
    from neo4j.exceptions import ClientError

    try:
        safe_user = _safe_neo4j_identifier(username, "username")
        safe_role = _safe_neo4j_identifier(role, "role")
    except ValueError as e:
        logger.error("[!] Invalid identifier: {0}".format(str(e)))
        return

    try:
        with driver.session(database="system") as system:
            system.run("CREATE USER " + safe_user + " SET PASSWORD $password CHANGE NOT REQUIRED;",
                        {"password": password})
        logger.info("[+] Created user {0} for neo4j.".format(username))
    except ClientError as e:
        if "User already exists" in str(e):
            logger.error("[!] User already exists {0}.".format(username))
        elif "Unsupported administration command" in str(e):
            logger.error("[!] Can't create user.")
        else:
            logger.error(str(e))

    # Check if Neo4j Enterprise features are available and set up roles
    try:
        with driver.session(database="system") as system:
            # Test if this is Neo4j Enterprise by trying to check components
            result = system.run("CALL dbms.components() YIELD name, edition")
            service_info = result.single()
            is_enterprise = "enterprise" in str(service_info)

            if is_enterprise:
                # For admin role, grant admin privileges directly
                if "admin" in role:
                    system.run("GRANT ROLE admin TO " + safe_user + ";")
                    logger.info("[+] Set {0} admin role for neo4j.".format(username))
                else:
                    # For other roles, create custom role and manage database access
                    safe_role_name = _safe_neo4j_identifier(username + "_role", "role name")
                    system.run("CREATE OR REPLACE ROLE " + safe_role_name + " AS COPY OF " + safe_role + ";")
                    # Note: Revoke all access and then grant specific access
                    try:
                        system.run("REVOKE ACCESS ON DATABASE * FROM " + safe_role_name + ";")
                    except:
                        logger.info("[!] Could not revoke all database access. This may be expected in some Neo4j configurations.")
                    system.run("GRANT ROLE " + safe_role_name + " TO " + safe_user + ";")
                    system.run("GRANT ACCESS ON DATABASE neo4j TO " + safe_role_name + ";")
                    logger.info("[+] Created {0}_role for neo4j.".format(username))
            else:
                logger.info("[+] Neo4j Community Edition detected. Role management is limited.")

    except ClientError as e:
        if "Role already exists" in str(e):
            logger.error("[!] Role already exists {0}.".format(username))
        elif "Unsupported administration command" in str(e):
            logger.error("[!] Can't create role. This feature is in Neo4j Enterprise.")
        else:
            logger.error(str(e))
    except Exception as e:
        logger.warning("[!] Could not determine Neo4j edition or set up roles: {0}".format(str(e)))

    logger.info("[+] User creation completed for {0}.".format(username))


# Delete user for neo4j
def delete_neo4j_user(driver, username):
    from neo4j.exceptions import ClientError

    try:
        safe_user = _safe_neo4j_identifier(username, "username")
    except ValueError as e:
        logger.error("[!] Invalid username: {0}".format(str(e)))
        return

    try:
        with driver.session(database="system") as system:
            system.run("DROP USER " + safe_user + ";")
        logger.info("[+] Delete user {0} for neo4j.".format(username))
    except ClientError as e:
        if "User does not exist" in str(e):
            logger.error("[!] User does not exist {0}.".format(username))
        elif "Unsupported administration command" in str(e):
            logger.error("[!] Can't delete user.")
        else:
            logger.error(str(e))


# Change user status for neo4j
def change_status_neo4j_user(driver, username, action):
    VALID_STATUS = {"suspended": "SUSPENDED", "active": "ACTIVE"}
    safe_action = VALID_STATUS.get(action)
    if safe_action is None:
        logger.error("[!] Invalid action for user status change: {0}".format(action))
        return

    try:
        safe_user = _safe_neo4j_identifier(username, "username")
    except ValueError as e:
        logger.error("[!] Invalid username: {0}".format(str(e)))
        return

    try:
        with driver.session(database="system") as neo4j_session:
            neo4j_session.run("ALTER USER " + safe_user + " SET STATUS " + safe_action + ";")
        logger.info("[+] Change user {0} status {1} for neo4j.".format(username, safe_action))
    except Exception as e:
        if "User does not exist" in str(e):
            logger.error("[!] User does not exist {0}.".format(username))
        elif "Unsupported administration command" in str(e):
            logger.error("[!] Can't change user status.")
        else:
            logger.error(str(e))


# Add user access role for database
def add_db_access_role(driver, username, dbname):
    try:
        safe_role_name = _safe_neo4j_identifier(username + "_role", "role name")
        safe_db = _safe_neo4j_identifier(dbname, "database name")
    except ValueError as e:
        logger.error("[!] Invalid identifier: {0}".format(str(e)))
        return

    try:
        with driver.session(database="system") as neo4j_session:
            neo4j_session.run("GRANT ACCESS ON DATABASE " + safe_db + " TO " + safe_role_name + ";")
        logger.info("[+] Added database access role: user {0} database {1}.".format(username, dbname))
    except Exception as e:
        if "Role does not exist" in str(e):
            logger.error("[!] User does not exist {0}.".format(username))
        elif "Unsupported administration command" in str(e):
            logger.error("[!] Can't add database access role.")
        else:
            logger.error(str(e))


# Delete user access role for database
def delete_db_access_role(driver, username, dbname):
    try:
        safe_role_name = _safe_neo4j_identifier(username + "_role", "role name")
        safe_db = _safe_neo4j_identifier(dbname, "database name")
    except ValueError as e:
        logger.error("[!] Invalid identifier: {0}".format(str(e)))
        return

    try:
        with driver.session(database="system") as neo4j_session:
            neo4j_session.run("REVOKE ACCESS ON DATABASE " + safe_db + " FROM " + safe_role_name + ";")
        logger.info("[+] Deleted database access role: user {0} database {1}.".format(username, dbname))
    except Exception as e:
        if "Role does not exist" in str(e):
            logger.error("[!] User does not exist {0}.".format(username))
        elif "Unsupported administration command" in str(e):
            logger.error("[!] Can't delete database access role.")
        else:
            logger.error(str(e))


# git clone or pull from url
def git_clone_pull(url, download_path):
    if OFFLINE_MODE:
        if os.path.exists(download_path):
            logger.info("[+] Offline mode: use local repository {0}.".format(download_path))
        else:
            logger.error("[!] Offline mode: local repository {0} was not found.".format(download_path))
        return
    if not url:
        logger.error("[!] Git repository URL is empty for {0}.".format(download_path))
        return

    import git

    # The repository ships an empty placeholder folder (sigma/.gitkeep). Treat it as
    # "not cloned yet" instead of failing on git.Repo() every time.
    if os.path.isdir(download_path) and not os.path.exists(os.path.join(download_path, ".git")):
        leftovers = [f for f in os.listdir(download_path) if f != ".gitkeep"]
        if not leftovers:
            placeholder = os.path.join(download_path, ".gitkeep")
            if os.path.exists(placeholder):
                os.remove(placeholder)
            os.rmdir(download_path)

    if os.path.exists(download_path):
        try:
            repo = git.Repo(download_path)
            o = repo.remotes.origin
            o.pull()
            logger.info("[+] git pull {0} repository.".format(download_path))
        except Exception as e:
            logger.error("[!] Can't pull {0} repository: {1}".format(download_path, e))
    else:
        try:
            git.Repo.clone_from(url, download_path, depth=1)
            logger.info("[+] git clone {0} to {1}.".format(url, download_path))
        except Exception as e:
            logger.error("[!] Can't clone git repository {0}: {1}".format(url, e))


# Load sigma rules
SIGMA_IGNORED_DIRS = {".github", "test", "tests", "config", "configs"}


def load_sigma(download_path):
    """
    Load Sigma rules
    Returns: (sigma_rules, eventids_set)
        sigma_rules: List of [event_ids, detection_conditions, title, description, level]
        eventids_set: Set of all Event IDs from loaded rules
    """
    # Lazy import for Sigma rule processing - must import at function level for availability
    import glob
    from sigma.collection import SigmaCollection
    from sigma.rule import SigmaRule
    
    # Note: rule.status is an Enum, so we convert to string for comparison
    allowed_status_str = ["stable", "test"]  # "experimental" etc can be added
    sigma_rules = []
    eventids = []
    skipped_dirs = 0
    skipped = {"status": 0, "count": 0, "unsupported": 0, "no_eventid": 0}

    if os.path.exists(download_path):
        logger.info("[+] Load sigma rules from {0}.".format(download_path))
        sigma_rules_files = glob.glob(download_path + '/**/*.yml', recursive=True)
        # Local rules shipped with LogonTracer (mirror of detection.py), always loaded
        custom_dir = os.path.join(FPATH, "sigma-custom")
        if os.path.isdir(custom_dir) and os.path.abspath(custom_dir) != os.path.abspath(download_path):
            sigma_rules_files += glob.glob(custom_dir + '/**/*.yml', recursive=True)
        
        for rules_file in sigma_rules_files:
            # Ignore the SigmaHQ repository's non-rule folders (.github, tests, config). Matching only
            # folder names inside the rules tree: the previous substring test on the whole path dropped
            # real rules (e.g. "...testsigning...", "..._config_...") and, when LogonTracer was installed
            # under a folder whose name contained "test" or "config", every rule.
            root = custom_dir if os.path.abspath(rules_file).startswith(os.path.abspath(custom_dir) + os.sep) else download_path
            folders = os.path.relpath(os.path.dirname(rules_file), root).split(os.sep)
            if any(part.lower() in SIGMA_IGNORED_DIRS for part in folders):
                skipped_dirs += 1
                continue

            try:
                # Load using modern SigmaCollection API
                collection = SigmaCollection.load_ruleset([rules_file], collect_errors=True)
                
                for rule in collection.rules:
                    # Check for errors in rule
                    if rule.errors:
                        logger.debug(f"[+] Rule {rules_file} has errors: {rule.errors}")
                        continue
                    
                    # Check logsource - must be Windows Security logs
                    logsource = rule.logsource
                    if not logsource:
                        continue
                        
                    product = logsource.product if logsource.product else ""
                    service = logsource.service if logsource.service else ""
                    
                    if "windows" not in product.lower() or "security" not in service.lower():
                        continue
                    
                    # Check status (Enum comparison - convert to string)
                    status_str = str(rule.status).lower() if rule.status else ""
                    if status_str not in allowed_status_str:
                        skipped["status"] += 1
                        continue
                    
                    # Skip count-based detection conditions
                    condition_str = " ".join(rule.detection.condition) if rule.detection.condition else ""
                    if re.search(r"count", condition_str, re.IGNORECASE):
                        skipped["count"] += 1
                        continue
                    
                    # Extract detection conditions using modern API
                    try:
                        detection_dict = extract_detection_conditions(rule)
                        if not detection_dict:
                            continue
                    except UnsupportedSigmaRule as e:
                        skipped["unsupported"] += 1
                        logger.debug("[+] Sigma rule {0} skipped: {1}".format(rules_file, e))
                        continue
                    except Exception as e:
                        logger.debug(f"[+] Can't extract detection from {rules_file}: {e}")
                        continue
                    
                    # Extract Event IDs
                    eid_list = extract_event_ids(detection_dict)
                    if not eid_list:
                        # the scan only evaluates rules for the EventIDs they name
                        skipped["no_eventid"] += 1
                        continue
                    eventids.extend(eid_list)
                    
                    # Get rule metadata
                    title = rule.title if rule.title else "Untitled"
                    description = rule.description if rule.description else ""
                    # Convert Enum to string for level
                    level = str(rule.level).lower() if rule.level else "unknown"
                    
                    sigma_rules.append([eid_list, detection_dict, title, description, level])
                    
            except Exception as e:
                logger.debug(f"[+] Can't load sigma rule file {rules_file}: {e}")
                continue
    else:
        logger.error("[!] Not found {0}.".format(download_path))

    logger.info("[+] Loaded {0} sigma rules for security event log analysis.".format(len(sigma_rules)))
    if skipped_dirs:
        logger.info("[+] {0} file(s) in .github/tests/config folders ignored.".format(skipped_dirs))
    if any(skipped.values()):
        logger.info("[+] Sigma rules skipped: {0} by status (only {1}), {2} count/correlation, {3} with unsupported "
                    "constructs, {4} without EventID.".format(skipped["status"], "/".join(allowed_status_str),
                                                               skipped["count"], skipped["unsupported"],
                                                               skipped["no_eventid"]))
    
    return sigma_rules, set(eventids)


def sigma_scan_evtx(evtx_files, sigma_rules_path, timezone=0):
    """
    Sigma scan only mode - scan EVTX files with Sigma rules without Neo4j processing
    
    Args:
        evtx_files: List of EVTX file paths to scan
        sigma_rules_path: Path to Sigma rules folder
        timezone: Timezone offset (default: 0)
    
    Returns:
        List of detection results
    """
    from evtx import PyEvtxParser
    from lxml import etree as lxml_etree
    
    # Load Sigma rules
    git_clone_pull(SIGMA_URL, os.path.join(FPATH, 'sigma'))
    sigma_rules, sigma_eventids = load_sigma(sigma_rules_path)
    
    if not sigma_rules:
        logger.error("[!] No Sigma rules loaded from {0}".format(sigma_rules_path))
        return []
    
    sigma_results = []
    total_events = 0
    matched_events = 0
    
    logger.info("[+] Starting Sigma-only scan on {0} file(s)".format(len(evtx_files)))
    
    for evtx_file in evtx_files:
        logger.info("[+] Scanning: {0}".format(evtx_file))
        
        # Check file exists and is EVTX format
        if not os.path.exists(evtx_file):
            logger.error("[!] File not found: {0}".format(evtx_file))
            continue
            
        with open(evtx_file, "rb") as fb:
            fb_data = fb.read(8)
            if fb_data != EVTX_HEADER:
                logger.error("[!] Not an EVTX file: {0}".format(evtx_file))
                continue
        
        # Parse EVTX file directly (not using xml_records which depends on args)
        try:
            with open(evtx_file, "rb") as evtx:
                parser = PyEvtxParser(evtx, number_of_threads=1)
                for record in parser.records():
                    total_events += 1
                    
                    if not total_events % 1000:
                        sys.stdout.write("\r[+] Processed {0} events, {1} detections".format(total_events, matched_events))
                        sys.stdout.flush()
                    
                    try:
                        node = to_lxml(record["data"])
                    except lxml_etree.XMLSyntaxError:
                        continue
                    
                    try:
                        eventid = int(node.xpath("/Event/System/EventID")[0].text)
                    except:
                        continue
                    
                    # Only process events that match Sigma rule event IDs
                    if eventid not in sigma_eventids:
                        continue
                    
                    # Get timestamp
                    try:
                        logtime = node.xpath("/Event/System/TimeCreated")[0].get("SystemTime")
                        etime = convert_logtime(logtime, timezone)
                    except:
                        etime = None
                    
                    # Get event data
                    event_data = node.xpath("/Event/EventData/Data")
                    
                    # Add EventID as a data element for matching
                    eventid_elem = lxml_etree.Element("Data")
                    eventid_elem.set("Name", "EventID")
                    eventid_elem.text = str(eventid)
                    enriched_event_data = list(event_data) + [eventid_elem]
                    
                    # Match against each Sigma rule
                    for search_eid, detection_dict, sigma_title, sigma_details, sigma_level in sigma_rules:
                        if eventid not in search_eid:
                            continue
                        
                        try:
                            if evaluate_sigma_condition(detection_dict, enriched_event_data):
                                matched_events += 1
                                
                                # Parse event XML into structured data
                                event_xml_bytes = lxml_etree.tostring(node, encoding="utf-8")
                                event_parsed = parse_event_xml(event_xml_bytes)
                                
                                sigma_results.append({
                                    "timestamp": etime.strftime("%Y-%m-%d %H:%M:%S") if etime else "-",
                                    "sigma_level": sigma_level,
                                    "sigma_title": sigma_title,
                                    "sigma_description": sigma_details,
                                    "event": event_parsed,
                                    "source_file": os.path.basename(evtx_file)
                                })
                        except Exception as e:
                            logger.debug("[!] Error evaluating rule '{0}': {1}".format(sigma_title, str(e)))
                            continue
        except Exception as e:
            logger.error("[!] Error parsing EVTX file {0}: {1}".format(evtx_file, str(e)))
            continue
    
    print()  # New line after progress
    logger.info("[+] Sigma scan completed: {0} detections from {1} events".format(matched_events, total_events))
    
    return sigma_results


def extract_detection_conditions(rule):
    """
    Extract detection conditions from modern SigmaRule object using parsed condition tree
    Returns dict with field:value mappings or complex nested structure
    
    This implementation uses pySigma's parsed condition tree to accurately handle
    complex conditions including parentheses, nested AND/OR/NOT, and field expressions.
    """
    if not rule.detection or not rule.detection.parsed_condition:
        return None
    
    # Get the parsed condition tree from pySigma
    # parsed_condition is a list, typically with one SigmaCondition
    sigma_condition = rule.detection.parsed_condition[0]
    
    if not sigma_condition.parsed:
        return None
    
    # Recursively walk the parsed condition tree
    return _parse_condition_node(sigma_condition.parsed)


class UnsupportedSigmaRule(Exception):
    """A Sigma construct the evaluator cannot honour: the rule is skipped (and counted) instead of
    being compared against the repr() of a pySigma object, which silently never matched."""


_SIGMA_COMPARE_SUFFIX = {"LT": "lt", "LTE": "lte", "GT": "gt", "GTE": "gte", "NEQ": "neq"}


def _sigma_value(field, value):
    """pySigma typed value -> (field with matcher suffixes, plain value or list of values)."""
    from sigma import types as st

    if isinstance(value, st.SigmaExpansion):
        # windash / base64offset / wide... are already expanded by pySigma: OR of the variants
        fields, values = set(), []
        for v in value.values:
            f, pv = _sigma_value(field, v)
            fields.add(f)
            values.extend(pv if isinstance(pv, list) else [pv])
        if len(fields) != 1:
            raise UnsupportedSigmaRule("mixed value types in expansion of {0}".format(field))
        return fields.pop(), values
    if isinstance(value, st.SigmaCasedString):
        return field + "|cased", str(value)
    if isinstance(value, st.SigmaString):
        return field, str(value)
    if isinstance(value, st.SigmaRegularExpression):
        # Sigma regexes are case-sensitive unless the i flag is given
        suffix = "|re"
        for flag in sorted(getattr(value, "flags", None) or (), key=lambda f: f.name):
            suffix += {"IGNORECASE": "|i", "MULTILINE": "|m", "DOTALL": "|s"}.get(flag.name, "")
        return field + suffix, value.regexp.to_plain()
    if isinstance(value, st.SigmaCIDRExpression):
        return field + "|cidr", str(value.cidr)
    if isinstance(value, st.SigmaCompareExpression):
        return field + "|" + _SIGMA_COMPARE_SUFFIX[value.op.name], str(value.number.number)
    if isinstance(value, st.SigmaNumber):
        return field, str(value.number)
    if isinstance(value, st.SigmaBool):
        return field, "true" if value.boolean else "false"
    if isinstance(value, st.SigmaNull):
        return field + "|null", ""
    if isinstance(value, st.SigmaExists):
        return field + "|exists", "true" if value.exists else "false"
    if isinstance(value, st.SigmaFieldReference):
        if getattr(value, "starts_with", False) or getattr(value, "ends_with", False):
            raise UnsupportedSigmaRule("fieldref with startswith/endswith")
        return field + "|fieldref", value.field
    raise UnsupportedSigmaRule("unsupported value type {0}".format(type(value).__name__))


def _parse_condition_node(node):
    """
    Recursively parse a pySigma condition tree node.
    Returns a dict structure compatible with evaluate_sigma_condition(); raises
    UnsupportedSigmaRule when part of the rule cannot be evaluated faithfully (a dropped
    sub-condition would widen an AND or narrow an OR without any warning).
    """
    from sigma.conditions import (
        ConditionAND, ConditionOR, ConditionNOT,
        ConditionFieldEqualsValueExpression, ConditionValueExpression,
    )

    if isinstance(node, (ConditionAND, ConditionOR)):
        args = [_parse_condition_node(arg) for arg in (getattr(node, "args", None) or [])]
        if not args:
            raise UnsupportedSigmaRule("empty {0}".format(type(node).__name__))
        if len(args) == 1:
            return args[0]
        return {"AND" if isinstance(node, ConditionAND) else "OR": args}

    if isinstance(node, ConditionNOT):
        if not getattr(node, "args", None):
            raise UnsupportedSigmaRule("empty NOT")
        return {"NOT": _parse_condition_node(node.args[0])}

    if isinstance(node, ConditionFieldEqualsValueExpression):
        field, value = _sigma_value(node.field, node.value)
        return {field: value}

    if isinstance(node, ConditionValueExpression):
        # keyword search: the value may appear in any EventData field
        field, value = _sigma_value("", node.value)
        return {field + "|keyword": value}

    raise UnsupportedSigmaRule("unsupported condition node {0}".format(type(node).__name__))


def parse_event_xml(xml_bytes):
    """
    Parse Windows Event Log XML and extract structured data
    
    Args:
        xml_bytes: XML bytes from lxml etree.tostring()
    
    Returns:
        dict: Structured event data with System and EventData fields
    """
    try:
        from lxml import etree as lxml_etree
        
        # Parse XML bytes
        if isinstance(xml_bytes, bytes):
            root = lxml_etree.fromstring(xml_bytes)
        else:
            root = xml_bytes
        
        event_data = {}
        
        # Extract System section
        system = root.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}System")
        if system is None:
            system = root.find(".//System")
        
        if system is not None:
            event_data["System"] = {}
            
            # EventID
            eventid_elem = system.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}EventID")
            if eventid_elem is None:
                eventid_elem = system.find(".//EventID")
            if eventid_elem is not None:
                event_data["System"]["EventID"] = eventid_elem.text
            
            # TimeCreated
            time_elem = system.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}TimeCreated")
            if time_elem is None:
                time_elem = system.find(".//TimeCreated")
            if time_elem is not None:
                event_data["System"]["TimeCreated"] = time_elem.get("SystemTime")
            
            # Computer
            computer_elem = system.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}Computer")
            if computer_elem is None:
                computer_elem = system.find(".//Computer")
            if computer_elem is not None:
                event_data["System"]["Computer"] = computer_elem.text
            
            # Channel
            channel_elem = system.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}Channel")
            if channel_elem is None:
                channel_elem = system.find(".//Channel")
            if channel_elem is not None:
                event_data["System"]["Channel"] = channel_elem.text
        
        # Extract EventData section
        eventdata = root.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}EventData")
        if eventdata is None:
            eventdata = root.find(".//EventData")
        
        if eventdata is not None:
            event_data["EventData"] = {}
            
            # Extract all Data elements with Name attribute
            for data_elem in eventdata.findall(".//{http://schemas.microsoft.com/win/2004/08/events/event}Data"):
                name = data_elem.get("Name")
                if name:
                    event_data["EventData"][name] = data_elem.text or ""
            
            # Also try without namespace
            if not event_data["EventData"]:
                for data_elem in eventdata.findall(".//Data"):
                    name = data_elem.get("Name")
                    if name:
                        event_data["EventData"][name] = data_elem.text or ""
        
        return event_data
        
    except Exception as e:
        logger.debug(f"[!] Error parsing event XML: {e}")
        return {}


def detection_item_to_dict(detection_item):
    """
    Convert SigmaDetection/SigmaDetectionItem to dict structure
    Converts all values to strings to match EVTX text data
    """
    try:
        # Use to_plain() method to convert to dict/list/value
        plain = detection_item.to_plain()
        
        # Convert all values to strings to match event data
        if isinstance(plain, dict):
            str_plain = {}
            for k, v in plain.items():
                if isinstance(v, list):
                    str_plain[k] = [str(item) for item in v]
                else:
                    str_plain[k] = str(v)
            return str_plain
        else:
            return plain
    except Exception as e:
        logger.debug(f"[+] Can't convert detection item to dict: {e}")
        return None


def extract_event_ids(detection_dict):
    """
    Extract Event IDs from detection dictionary
    Returns list of event IDs (as integers for comparison with parsed eventid)
    """
    event_ids = []
    
    def search_eventid(obj):
        """Recursively search for EventID field"""
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key.lower() == "eventid":
                    if isinstance(value, list):
                        # Convert to int for comparison
                        event_ids.extend([int(v) for v in value])
                    else:
                        # Convert to int for comparison
                        event_ids.append(int(value))
                else:
                    search_eventid(value)
        elif isinstance(obj, list):
            for item in obj:
                search_eventid(item)
    
    search_eventid(detection_dict)
    return event_ids


# Sigma rule matching helpers (updated for modern pySigma)

def match_cidr(ip_address, cidr_range):
    """
    Check if an IP address is within a CIDR range.
    
    Args:
        ip_address: IP address string to check
        cidr_range: CIDR range string (e.g., '10.0.0.0/8')
    
    Returns:
        bool: True if IP is in the range, False otherwise
    """
    try:
        import ipaddress
        
        # Handle empty or invalid input
        if not ip_address or ip_address == '-':
            return False
        
        # Parse the IP address
        try:
            ip = ipaddress.ip_address(ip_address.strip())
        except ValueError:
            return False
        
        # Parse the network
        try:
            network = ipaddress.ip_network(cidr_range.strip(), strict=False)
        except ValueError:
            return False
        
        # Check if IP is in network
        return ip in network
        
    except Exception:
        return False


def _sigma_number(text):
    text = str(text).strip()
    try:
        return int(text, 0)
    except ValueError:
        return float(text)


def match_field_with_modifier(field_name, field_value, event_value):
    """
    Match one event value against a Sigma value list (OR), honouring the matcher suffixes
    produced by _sigma_value(): cidr, re (+ i/m/s flags), cased, lt/lte/gt/gte/neq and the
    legacy contains/startswith/endswith/base64/all names. Plain values are case-insensitive
    with * and ? wildcards, as in the Sigma specification.
    """
    if event_value is None:
        return False

    parts = field_name.split('|')
    modifiers = [m.lower() for m in parts[1:]]
    values = field_value if isinstance(field_value, list) else [field_value]
    event_str = str(event_value)

    for value in values:
        value_str = str(value)
        try:
            if 'cidr' in modifiers:
                matched = match_cidr(event_str, value_str)
            elif 're' in modifiers:
                flags = 0
                flags |= re.IGNORECASE if 'i' in modifiers else 0
                flags |= re.MULTILINE if 'm' in modifiers else 0
                flags |= re.DOTALL if 's' in modifiers else 0
                matched = re.search(value_str, event_str, flags) is not None
            elif any(m in modifiers for m in ('lt', 'lte', 'gt', 'gte', 'neq')):
                left, right = _sigma_number(event_str), _sigma_number(value_str)
                matched = {'lt': left < right, 'lte': left <= right, 'gt': left > right,
                           'gte': left >= right, 'neq': left != right}[
                    next(m for m in modifiers if m in ('lt', 'lte', 'gt', 'gte', 'neq'))]
            elif 'contains' in modifiers:
                matched = value_str.lower() in event_str.lower()
            elif 'startswith' in modifiers:
                matched = event_str.lower().startswith(value_str.lower())
            elif 'endswith' in modifiers:
                matched = event_str.lower().endswith(value_str.lower())
            elif 'base64' in modifiers:
                import base64
                decoded = base64.b64decode(event_str).decode('utf-8', errors='ignore')
                matched = value_str.lower() in decoded.lower()
            else:
                flags = 0 if 'cased' in modifiers else re.IGNORECASE
                matched = re.fullmatch(convert_to_regex_pattern(value_str), event_str, flags | re.DOTALL) is not None
        except (re.error, ValueError, TypeError):
            matched = False
        if matched:
            return True
    return False


def sigma_search(sigma_filter, event_data):
    """
    Evaluate one field filter (implicit AND of its keys) against the EventData elements.
    An empty <Data/> element (text None) is the empty string, so `Field: ''` matches it.
    """
    if not sigma_filter:
        return False

    fields = {}
    for data in event_data:
        name = data.get("Name")
        if name is not None:
            fields.setdefault(name, []).append(data.text if data.text is not None else "")

    for sigma_key, sigma_text in sigma_filter.items():
        parts = sigma_key.split('|')
        base_field = parts[0]
        modifiers = [m.lower() for m in parts[1:]]
        present = fields.get(base_field)

        if 'keyword' in modifiers:
            key = '|'.join([""] + [m for m in parts[1:] if m.lower() != 'keyword'])
            matched = any(match_field_with_modifier(key, sigma_text, v) for vs in fields.values() for v in vs)
        elif 'null' in modifiers:
            matched = present is None or all(v == "" for v in present)
        elif 'exists' in modifiers:
            matched = (present is not None) == (str(sigma_text).lower() == "true")
        elif 'fieldref' in modifiers:
            other = fields.get(str(sigma_text))
            matched = bool(present and other) and any(v.lower() == o.lower() for v in present for o in other)
        else:
            matched = present is not None and any(match_field_with_modifier(sigma_key, sigma_text, v) for v in present)

        if not matched:
            return False
    return True


def convert_to_regex_pattern(value):
    """
    Convert Sigma value to regex pattern
    Handles wildcards (* and ?) and returns escaped regex
    """
    if value is None:
        return ".*"
    
    # Convert to string
    value_str = str(value)
    
    # If it already looks like a pattern with wildcards
    if '*' in value_str or '?' in value_str:
        # Escape special regex characters except * and ?
        escaped = re.escape(value_str)
        # Convert Sigma wildcards to regex
        escaped = escaped.replace(r'\*', '.*')  # * -> .*
        escaped = escaped.replace(r'\?', '.')   # ? -> .
        return escaped
    else:
        # Exact match - escape all special characters
        return re.escape(value_str)


def evaluate_sigma_condition(detection_dict, event_data):
    """
    Evaluate Sigma detection conditions against event data
    
    Args:
        detection_dict: Detection dictionary from modern pySigma API
        event_data: Event data to match against
    
    Returns:
        True if condition matches, False otherwise
    """
    if not detection_dict:
        return False
    
    # Simple dict case: direct field matching (implicit AND)
    if isinstance(detection_dict, dict):
        # Check for explicit condition operators
        if "AND" in detection_dict:
            # AND all items
            items = detection_dict["AND"]
            if isinstance(items, list):
                return all(evaluate_sigma_condition(item, event_data) for item in items)
            else:
                return evaluate_sigma_condition(items, event_data)
        
        elif "OR" in detection_dict:
            # OR all items
            items = detection_dict["OR"]
            if isinstance(items, list):
                return any(evaluate_sigma_condition(item, event_data) for item in items)
            else:
                return evaluate_sigma_condition(items, event_data)
        
        elif "NOT" in detection_dict:
            # NOT the item
            item = detection_dict["NOT"]
            return not evaluate_sigma_condition(item, event_data)
        
        else:
            # Normal field:value matching (implicit AND of all fields)
            return sigma_search(detection_dict, event_data)
    
    # List case: evaluate each item
    elif isinstance(detection_dict, list):
        # Default to OR logic for lists
        return any(evaluate_sigma_condition(item, event_data) for item in detection_dict)
    
    # Single value case
    else:
        return False


# Helpers
def convert_ticket_encryption_type(encryption_type_id):
    """
    Convert Ticket Encryption Type ID to Type Name
    Based on Microsoft documentation: 
    https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768
    
    Handles input formats like "0x17", "23", "RC4-HMAC" etc.
    """
    if encryption_type_id is None or encryption_type_id == "-":
        return "-"
    
    # Remove any whitespace and convert to string
    type_id = str(encryption_type_id).strip()
    
    # If empty string, return default
    if not type_id:
        return "-"
    
    # Try direct lookup first (for pre-formatted values)
    if type_id in TICKET_ENCRYPTION_TYPES:
        return TICKET_ENCRYPTION_TYPES[type_id]

    # Return original value if no conversion found
    return type_id

def _child_env(neo4j_password):
    """Environment for the parser subprocess: inherits ours plus the Neo4j password."""
    env = dict(os.environ)
    env[NEO4J_PASSWORD_ENV] = neo4j_password
    return env


def normalize_username(raw):
    """Same normalisation the graph uses: 'user@' for accounts, '-' for machine/invalid names."""
    if raw is None or re.search(UCHECK, str(raw)):
        return "-"
    username = str(raw).split("@")[0]
    if username[-1:] not in "$":
        return username.lower() + "@"
    return "-"


def new_detection_engine():
    """Build the rule engine with thresholds from config.yml (section 'detection', optional)."""
    from detection import DetectionEngine
    return DetectionEngine(normalize_username, DETECTION_CONFIG, logger)


class _FieldData:
    """Minimal stand-in for an lxml <Data Name=...> element (used by the Elasticsearch path)."""
    __slots__ = ("_name", "text")

    def __init__(self, name, text):
        self._name = name
        self.text = None if text is None else str(text)

    def get(self, key, default=None):
        return self._name if key == "Name" else default


def event_fields(event_data):
    """{Name: text} dict from a list of <Data> elements."""
    return {d.get("Name"): d.text for d in event_data if d.get("Name")}


def flatten(l):
    for i in l:
        if type(i) == list:
            yield from flatten(i)
        else:
            yield i

def reescape(data):
    return str(data).replace('*', '.*').replace('\\', '\\\\' ).replace('$', '\\$' )

def depth(k):
    if not k:
        return 0
    else:
        if isinstance(k, list):
            return 1 + max(depth(i) for i in k)
        else:
            return 0


# Parse the EVTX file
# Batched graph writes: one UNWIND per batch inside a write transaction instead of one auto-commit
# query per row. With the indexes below, MATCH on Username/IPAddress no longer scans every node.
NEO4J_WRITE_BATCH = 5000

statement_ip_batch = """
  UNWIND $rows AS row
  MERGE (ip:IPAddress{ IP: row.IP })
  SET ip.rank = row.rank, ip.hostname = row.hostname, ip.status = row.status
  """

statement_user_batch = """
  UNWIND $rows AS row
  MERGE (user:Username{ user: row.user })
  SET user.rights = row.rights, user.sid = row.sid, user.rank = row.rank, user.status = row.status,
      user.counts = row.counts, user.counts4624 = row.counts4624, user.counts4625 = row.counts4625,
      user.counts4768 = row.counts4768, user.counts4769 = row.counts4769, user.counts4776 = row.counts4776,
      user.detect = row.detect
  """

statement_domain_batch = """
  UNWIND $rows AS row
  MERGE (domain:Domain{ domain: row.domain })
  """

statement_r_batch = """
  UNWIND $rows AS row
  MATCH (user:Username{ user: row.user })
  MATCH (ip:IPAddress{ IP: row.IP })
  CREATE (ip)-[event:Event]->(user)
  SET event.id = row.id, event.logintype = row.logintype, event.status = row.status,
      event.count = row.count, event.authname = row.authname, event.servicename = row.servicename,
      event.ticketencryptiontype = row.ticketencryptiontype, event.date = row.date,
      event.substatus = row.substatus, event.subject = row.subject
  """

statement_dr_batch = """
  UNWIND $rows AS row
  MATCH (domain:Domain{ domain: row.domain })
  MATCH (user:Username{ user: row.user })
  CREATE (user)-[group:Group]->(domain)
  """

NEO4J_INDEXES = [
    "CREATE INDEX logontracer_username_user IF NOT EXISTS FOR (n:Username) ON (n.user)",
    "CREATE INDEX logontracer_ipaddress_ip IF NOT EXISTS FOR (n:IPAddress) ON (n.IP)",
    "CREATE INDEX logontracer_domain_domain IF NOT EXISTS FOR (n:Domain) ON (n.domain)",
    "CREATE INDEX logontracer_id_id IF NOT EXISTS FOR (n:ID) ON (n.id)",
]


def neo4j_ensure_indexes(session):
    """Create the lookup indexes used by the MATCH clauses (idempotent; Neo4j 4.x/5.x syntax)."""
    for statement in NEO4J_INDEXES:
        try:
            session.run(statement).consume()
        except Exception as e:
            logger.warning("[!] Could not create Neo4j index ({0}); import continues without it.".format(type(e).__name__))


def neo4j_clear_database(session, batch=10000):
    """
    Delete all nodes and relationships in batches. A single 'MATCH (n) DETACH DELETE n' runs as one
    transaction and can exhaust the Neo4j heap on a graph with millions of relationships.
    """
    while True:
        deleted = session.run("MATCH (n) WITH n LIMIT $batch DETACH DELETE n RETURN count(*) AS deleted",
                              {"batch": batch}).single()["deleted"]
        if not deleted:
            break


def _neo4j_value(value):
    """numpy scalars -> plain Python values, so the stored property types do not depend on pandas dtypes."""
    return value.item() if hasattr(value, "item") and not isinstance(value, (str, bytes)) else value


def neo4j_write_batches(session, query, rows, batch=NEO4J_WRITE_BATCH):
    """Run an UNWIND query over rows in batches, each batch in its own write transaction."""
    def _work(tx, chunk):
        tx.run(query, {"rows": chunk}).consume()

    write = getattr(session, "execute_write", None) or session.write_transaction
    for start in range(0, len(rows), batch):
        write(_work, rows[start:start + batch])


def write_graph(session, event_set, event_set_bydate, username_set, admins, addusers, delusers, addgroups,
                removegroups, sids, hosts, domains, domain_set_uniq, timelines, detects, ranks, engine,
                starttime, endtime, deletelog, policylist, es_client=None, es_timestamp=None,
                host_names=None, host_conflicts=None, tohours=None):
    """
    Write the analysed data to Neo4j (and to Elasticsearch when es_client is given).

    hosts: IP -> hostname mapping applied to event_set (build_host_mapping); host_names: every name
    seen per IP; host_conflicts: IPs used by several hosts (kept as IP nodes).
    """
    neo4j_ensure_indexes(session)
    host_names = host_names or {}
    host_conflicts = host_conflicts or set()

    # Node "hostname" property: the IP address(es) of a merged host, or the names of a reused IP.
    # A single inverse dict kept only the last IP of a host with several addresses.
    host_ips = {}
    for ip, name in hosts.items():
        host_ips.setdefault(name, set()).add(ip)
    aliases = host_aliases(hosts)
    ip_rows = []
    for ipaddress in event_set["ipaddress"].drop_duplicates():
        if ipaddress in host_ips:
            hostname = ",".join(sorted(host_ips[ipaddress]))
        elif ipaddress in host_conflicts:
            hostname = ",".join(sorted(host_names.get(ipaddress, {ipaddress})))
        else:
            hostname = ipaddress
        # rule-engine flags recorded under the node's IP addresses belong to the merged host node
        ip_rows.append({"IP": ipaddress, "rank": ranks[ipaddress], "hostname": hostname,
                        "status": node_host_status(engine, ipaddress, aliases) or "-"})
        # add host data to Elasticsearch
        if es_client is not None:
            es_doc = es_doc_ip.format(**{"datetime": es_timestamp, "IP": ipaddress, "rank": ranks[ipaddress], "hostname": hostname})
            post_es("logontracer-host-index", es_client, es_doc)
    neo4j_write_batches(session, statement_ip_batch, ip_rows)

    user_rows = []
    for i, username in enumerate(username_set):
        sid = sids.get(username, "-")
        if username in admins:
            rights = "system"
        else:
            rights = "user"
        ustatus = ""
        if username in addusers:
            ustatus += "Created(" + addusers[username] + ") "
        if username in delusers:
            ustatus += "Deleted(" + delusers[username] + ") "
        if sid in addgroups:
            ustatus += addgroups[sid]
        if sid in removegroups:
            ustatus += removegroups[sid]
        ustatus += engine.user_status(username)
        if not ustatus:
            ustatus = "-"

        user_rows.append({"user": username[:-1], "rank": ranks.get(username, 0.0), "rights": rights, "sid": sid, "status": ustatus,
                          "counts": ",".join(map(str, timelines[i*6])), "counts4624": ",".join(map(str, timelines[i*6+1])),
                          "counts4625": ",".join(map(str, timelines[i*6+2])), "counts4768": ",".join(map(str, timelines[i*6+3])),
                          "counts4769": ",".join(map(str, timelines[i*6+4])), "counts4776": ",".join(map(str, timelines[i*6+5])),
                          "detect": ",".join(map(str, detects[i]))})
        # add user data to Elasticsearch
        if es_client is not None:
            es_doc = es_doc_user.format(**{"datetime": es_timestamp, "user": username[:-1], "rights": rights, "sid": sid, "status": ustatus, "rank": ranks.get(username, 0.0)})
            post_es("logontracer-user-index", es_client, es_doc)
    neo4j_write_batches(session, statement_user_batch, user_rows)

    neo4j_write_batches(session, statement_domain_batch, [{"domain": domain} for domain in domains])

    # add the (username)-(event)-(ip) links
    event_rows = [{"user": row["username"][:-1], "IP": row["ipaddress"], "id": _neo4j_value(row["eventid"]),
                   "logintype": _neo4j_value(row["logintype"]), "status": row["status"], "count": _neo4j_value(row["count"]),
                   "authname": row["authname"], "date": _neo4j_value(row["date"]), "servicename": row["servicename"],
                   "ticketencryptiontype": row["ticketencryptiontype"], "substatus": row["substatus"],
                   "subject": row["subject"][:-1] if row["subject"].endswith("@") else row["subject"]}
                  for row in event_set_bydate.to_dict("records")]
    neo4j_write_batches(session, statement_r_batch, event_rows)

    # add (username)-()-(domain) links
    neo4j_write_batches(session, statement_dr_batch, [{"user": username[:-1], "domain": domain} for username, domain in domain_set_uniq])

    # add the date node to neo4j
    session.run(statement_date, {"Daterange": "Daterange", "start": datetime.datetime(*starttime.timetuple()[:4]).strftime("%Y-%m-%d %H:%M:%S"),
                                 "end": datetime.datetime(*endtime.timetuple()[:4]).strftime("%Y-%m-%d %H:%M:%S")})

    # add one delete flag node per audit-log clear: deletelog is a flat list of (time, user, domain);
    # only the first clear used to be written.
    for k in range(0, len(deletelog) - 2, 3):
        session.run(statement_del, {"deletetime": deletelog[k], "user": deletelog[k + 1], "domain": deletelog[k + 2]})

    if len(policylist):
        # Users that changed the audit policy (T1562.002) are linked even when they have no logon
        # event: the relationship used to need an existing Username node, so the change was left
        # unlinked. Machine accounts stay unlinked; their name is kept on the ID node.
        if tohours is None:
            tohours = int((endtime - starttime).total_seconds() / 3600)
        zeros = ",".join(["0.0"] * (tohours + 1))
        unlinked = 0
        id = 0
        for policy in policylist:
            if policy[2] in CATEGORY_IDs:
                category = CATEGORY_IDs[policy[2]]
            else:
                category = policy[2]
            if policy[3] in AUDITING_CONSTANTS:
                sub = AUDITING_CONSTANTS[policy[3]]
            else:
                sub = policy[3]
            username = policy[1]
            actor = policy[5] if len(policy) > 5 else (username[:-1] if username != "-" else "-")
            # add the policy id node to neo4j
            session.run(statement_pl, {"id": id, "changetime": policy[0], "category": category, "sub": sub,
                                       "user": actor})
            if username != "-":
                # add (username)-(policy)-(id) link to neo4j
                session.run(statement_pr_merge, {"user": username[:-1], "id": id, "date": policy[4],
                                                 "rights": "system" if username in admins else "user",
                                                 "sid": sids.get(username, "-"), "zeros": zeros})
            else:
                unlinked += 1
            id += 1
        if unlinked:
            logger.info("[+] {0} audit policy change(s) by machine accounts are kept on the ID node (user property) "
                        "without a user link.".format(unlinked))

    logger.info("[+] Creation of a graph data finished.")


# --- Logon event extraction (shared by the EVTX/XML and Elasticsearch paths) ---------------------

# Events drawn as (host)-[Event]->(user) relationships.
# 4771 (Kerberos pre-authentication failed) and 4648 (explicit credentials) were only seen by the
# rule engine; hunting for Kerberos spraying and lateral movement needs them in the graph.
GRAPH_EVENT_IDS = [4624, 4625, 4768, 4769, 4776, 4771, 4648]
# Windows status codes: NTSTATUS for 4624/4625/4776 (0xc000006d) and Kerberos codes for
# 4768/4769/4771 (0x6, 0x18, 0xf). Only 8-digit codes were accepted, so every Kerberos failure
# code was stored as "-" and the MS14-068 query (status 0xf) could never match.
STATUS_PATTERN = re.compile(r"\A0x[0-9a-fA-F]{1,8}\Z")
SID_PATTERN = re.compile(r"\AS-[0-9\-]*\Z")
# NULL SID: 4625 carries it as TargetUserSid. It must not replace the user's real SID, which is
# used to show group membership changes on the user.
NULL_SID = "S-1-0-0"
LOCAL_TARGETS = {"localhost", "127.0.0.1", "::1", "-", ""}
EVENT_COLUMNS = ["eventid", "ipaddress", "username", "logintype", "status", "authname", "servicename",
                 "ticketencryptiontype", "substatus", "subject", "date"]
EVENT_GROUP_KEYS = [c for c in EVENT_COLUMNS if c != "date"]


def _graph_host(value):
    """Normalise a client address or workstation name as the previous field loop did (None if rejected)."""
    if value is None:
        return None
    if re.search(HCHECK, value) and not (re.search(IPv4_PATTERN, value) or re.search(r"\A::ffff:\d+\.\d+\.\d+\.\d+\Z", value)
                                         or re.search(IPv6_PATTERN, value)):
        return None
    return value.split("@")[0].lower().replace("::ffff:", "").replace("\\", "")


def _graph_user(value):
    """Account name -> "name@" ("-" for machine accounts and invalid names), as in the graph."""
    if value is None or re.search(UCHECK, value):
        return "-"
    name = value.split("@")[0]
    if not name or name[-1:] == "$":
        return "-"
    return name.lower() + "@"


def _computer_short_name(computer):
    """'WS01.exemplo.pt' -> 'ws01' (same form as WorkstationName in 4624/4625)."""
    if not computer:
        return "-"
    return computer.split(".")[0].lower() or "-"


def extract_logon(eventid, fields, computer=None):
    """
    Turn one logon-type event into the values of a graph relationship, or None when it is not drawn.

    fields: {Data Name: text} of the event; computer: System/Computer (used by 4648, whose source is
    the machine that logged the event).
    """
    get = fields.get
    result = {"ipaddress": "-", "hostname": "-", "username": "-", "domain": "-", "sid": "-", "logintype": 0,
              "status": "-", "substatus": "-", "authname": "-", "servicename": "-",
              "ticketencryptiontype": "-", "subject": "-"}

    if eventid == 4648:
        # Explicit credentials: the account whose credentials were used, from the machine that
        # logged the event, towards TargetServerName (stored as servicename).
        target = (get("TargetServerName") or "").strip().lower()
        if target in LOCAL_TARGETS:
            return None
        result["ipaddress"] = _computer_short_name(computer)
        result["servicename"] = target
        result["subject"] = _graph_user(get("SubjectUserName"))
    else:
        address = _graph_host(get("IpAddress"))
        if address is None or address == "-":
            workstation = _graph_host(get("Workstation"))
            if workstation is not None:
                address = workstation
        if address is not None:
            result["ipaddress"] = address
        hostname = _graph_host(get("WorkstationName"))
        if hostname is not None:
            result["hostname"] = hostname

    result["username"] = _graph_user(get("TargetUserName"))
    domain = get("TargetDomainName")
    if domain is not None and not re.search(HCHECK, domain) and domain.strip():
        result["domain"] = domain.upper()
    for key in ("TargetUserSid", "TargetSid"):
        sid = get(key)
        if sid is not None and SID_PATTERN.search(sid) and sid != NULL_SID:
            result["sid"] = sid
    logon_type = get("LogonType")
    if logon_type is not None and re.search(r"\A\d{1,2}\Z", logon_type):
        result["logintype"] = int(logon_type)
    status = get("Status")
    if status is not None and STATUS_PATTERN.search(status.strip()):
        result["status"] = status.strip().lower()
    if eventid == 4625:
        substatus = get("SubStatus")
        if substatus is not None and STATUS_PATTERN.search(substatus.strip()):
            result["substatus"] = substatus.strip().lower()
    for key in ("AuthenticationPackageName", "PackageName"):
        package = get(key)
        if package is not None and re.search(r"\A\w*\Z", package):
            result["authname"] = package
    if eventid == 4771:
        result["authname"] = "Kerberos"
    if eventid in (4768, 4769):
        if get("ServiceName") is not None:
            result["servicename"] = get("ServiceName")
        if get("TicketEncryptionType") is not None:
            result["ticketencryptiontype"] = convert_ticket_encryption_type(get("TicketEncryptionType"))

    if (result["username"] in ("-", "anonymous logon@") or result["ipaddress"] in ("::1", "127.0.0.1")
            or (result["ipaddress"] == "-" and result["hostname"] == "-")):
        return None
    result["source"] = result["ipaddress"] if result["ipaddress"] != "-" else result["hostname"]
    return result


def _epoch(dt):
    """
    Epoch seconds of a naive wall-clock datetime (already shifted by -z), read as UTC.
    datetime.timestamp() used the server's local time zone: values changed with the server's TZ and
    were ambiguous around DST, and did not match the browser's filters when the two TZs differed.
    """
    return calendar.timegm(dt.timetuple())


def build_host_mapping(hosts, host_names):
    """
    IP -> hostname mapping used to merge an IP node into its workstation name.

    hosts keeps the last name seen per IP (cache format); host_names keeps every name. An IP seen with
    more than one name (DHCP/VPN reuse) is not merged: merging attributed the whole period to the last
    machine. Returns (mapping, conflicts).
    """
    if host_names:
        conflicts = {ip for ip, names in host_names.items() if len(names) > 1}
    else:
        conflicts = set()
    mapping = {ip: name for ip, name in hosts.items() if ip not in conflicts}
    return mapping, conflicts


def host_aliases(mapping):
    """Graph node -> raw keys (IPs and the name itself) that the rule engine may have flagged."""
    aliases = {}
    for ip, name in mapping.items():
        aliases.setdefault(name, {name}).add(ip)
    return aliases


def node_host_status(engine, node, aliases):
    """Rule-engine flags of a host node, including those recorded under its IP addresses."""
    labels = {}
    for key in sorted(aliases.get(node, {node})):
        for label, when in engine.host_flags.get(key, {}).items():
            labels.setdefault(label, when)
    return "".join("{0}({1}) ".format(label, when) for label, when in labels.items())


_MEMBER_CN = re.compile(r"\ACN=((?:\\.|[^,])+)", re.IGNORECASE)


def _member_user(member_name):
    """'CN=Ana Silva,OU=...' -> 'ana silva@' (account named in a group change), '-' if unknown."""
    match = _MEMBER_CN.search(member_name or "")
    if not match:
        return "-"
    return _graph_user(re.sub(r"\\(.)", r"\1", match.group(1)))


def record_group_change(eventid, fields, etime, addgroups, removegroups, member_names):
    """
    Group membership change (4728/4732/4756 add, 4729/4733/4757 remove), keyed by the member SID.

    Every change is kept: assigning the last one only meant that, e.g., "added to Backup Operators"
    then "added to Domain Admins" showed only the second. The member's name (MemberName CN) is kept
    so accounts that never logged on can still be shown in the graph.
    """
    usid = fields.get("MemberSid") or "-"
    if usid == "-" or not SID_PATTERN.search(usid):
        return
    groupname = fields.get("TargetUserName") or "-"
    if re.search(UCHECK, groupname):
        groupname = "-"
    if eventid in (4728, 4732, 4756):
        target, text = addgroups, "AddGroup: "
    else:
        target, text = removegroups, "RemoveGroup: "
    text += groupname + "(" + etime.strftime("%Y-%m-%d %H:%M:%S") + ") "
    if text not in target.get(usid, ""):
        target[usid] = target.get(usid, "") + text
    member = _member_user(fields.get("MemberName"))
    if member != "-":
        member_names[usid] = member


def account_only_users(username_set, addusers, delusers, addgroups, removegroups, sids, member_names,
                       flagged_users=()):
    """
    Accounts that were created, deleted, changed group membership or were flagged by a rule
    (e.g. 4738 DONT_REQUIRE_PREAUTH set on a service account, 1102 by an admin) but have no logon
    event. They had no Username node, so neither "deleted or added users" nor the flag could be
    seen (T1136 / T1098 / T1558.004). Returns the new users and fills sids for them.
    """
    known = set(username_set)
    sid_owner = {sid: user for user, sid in sids.items()}
    extra = []
    for user in list(addusers) + list(delusers) + sorted(flagged_users):
        if user != "-" and user not in known:
            known.add(user)
            extra.append(user)
    for sid in list(addgroups) + list(removegroups):
        if sid in sid_owner:
            continue
        user = member_names.get(sid, "-")
        if user == "-":
            continue
        if user not in known:
            known.add(user)
            extra.append(user)
        if user not in sids:
            sids[user] = sid
            sid_owner[sid] = user
    return extra


def _first_event_time(path):
    """Timestamp string of the first record of an EVTX/XML file ("" if it cannot be read)."""
    try:
        if args.evtx:
            from evtx import PyEvtxParser
            with open(path, "rb") as fh:
                for record in PyEvtxParser(fh, number_of_threads=1).records():
                    return str(record.get("timestamp", ""))
        else:
            with open(path, "r", encoding="utf8", errors="ignore") as fh:
                for line in fh:
                    match = re.search(r'SystemTime=[\'"]([^\'"]+)', line)
                    if match:
                        return match.group(1)
    except Exception:
        logger.warning("[!] Could not read the first event time of {0}.".format(os.path.basename(path)))
    return ""


def sort_by_first_event_time(paths):
    """Return the files ordered by the time of their first record (stable for unreadable files)."""
    if len(paths) < 2:
        return list(paths)
    ordered = sorted(paths, key=_first_event_time)
    if ordered != list(paths):
        logger.info("[+] Files reordered by first event time.")
    return ordered


def parse_evtx(evtx_list, case):
    import pandas as pd
    import pickle
    from evtx import PyEvtxParser
    from neo4j import GraphDatabase
    
    cache_dir = os.path.join(CACHE_ROOT, case)

    # Download sigma rules from github
    if args.sigma:
        git_clone_pull(SIGMA_URL, os.path.join(FPATH, 'sigma'))

        # Load sigma rules
        sigma_rules, sigma_eventids = load_sigma(os.path.join(FPATH, 'sigma'))
    else:
        sigma_eventids = []

    # Load cache files
    cache_loaded = bool(args.add and os.path.exists(cache_dir) and len(os.listdir(cache_dir)))
    if cache_loaded:
        logger.info("[+] Load cashe files.")
        event_set = pd.read_pickle(os.path.join(cache_dir, "event_set.pkl"))
        # caches from older versions have no substatus/subject columns
        for column in EVENT_COLUMNS:
            if column not in event_set.columns:
                event_set[column] = "-"
        event_set = event_set[EVENT_COLUMNS]
        count_set = pd.read_pickle(os.path.join(cache_dir, "count_set.pkl"))
        ml_frame = pd.read_pickle(os.path.join(cache_dir, "ml_frame.pkl"))
        with open(os.path.join(cache_dir, "username_set.pkl"), "rb") as f:
            username_set = pickle.load(f)
        with open(os.path.join(cache_dir, "domain_set.pkl"), "rb") as f:
            domain_set = pickle.load(f)
        with open(os.path.join(cache_dir, "admins.pkl"), "rb") as f:
            admins = pickle.load(f)
        with open(os.path.join(cache_dir, "domains.pkl"), "rb") as f:
            domains = pickle.load(f)
        with open(os.path.join(cache_dir, "ntmlauth.pkl"), "rb") as f:
            ntmlauth = pickle.load(f)
        with open(os.path.join(cache_dir, "deletelog.pkl"), "rb") as f:
            deletelog = pickle.load(f)
        with open(os.path.join(cache_dir, "policylist.pkl"), "rb") as f:
            policylist = pickle.load(f)
        with open(os.path.join(cache_dir, "addusers.pkl"), "rb") as f:
            addusers = pickle.load(f)
        with open(os.path.join(cache_dir, "delusers.pkl"), "rb") as f:
            delusers = pickle.load(f)
        with open(os.path.join(cache_dir, "addgroups.pkl"), "rb") as f:
            addgroups = pickle.load(f)
        with open(os.path.join(cache_dir, "removegroups.pkl"), "rb") as f:
            removegroups = pickle.load(f)
        with open(os.path.join(cache_dir, "sids.pkl"), "rb") as f:
            sids = pickle.load(f)
        with open(os.path.join(cache_dir, "hosts.pkl"), "rb") as f:
            hosts = pickle.load(f)
        # (Computer -> EventRecordIDs) of the events already imported, to skip duplicates on --add.
        # Caches written by older versions do not have it.
        seen_records = {}
        if os.path.exists(os.path.join(cache_dir, "seen_records.pkl")):
            with open(os.path.join(cache_dir, "seen_records.pkl"), "rb") as f:
                seen_records = pickle.load(f)
        else:
            logger.info("[+] Cache has no record index (older version): duplicates of earlier imports cannot be detected.")
        # every hostname seen per IP (to keep reused IPs apart); older caches only have the last one
        host_names = {}
        if os.path.exists(os.path.join(cache_dir, "host_names.pkl")):
            with open(os.path.join(cache_dir, "host_names.pkl"), "rb") as f:
                host_names = pickle.load(f)
        # domain names are upper-cased since this version; normalise older caches the same way
        domains = list(dict.fromkeys(d.upper() for d in domains))
        domain_set = [list(pair) for pair in dict.fromkeys((u, d.upper()) for u, d in domain_set)]
        member_names = {}
        if os.path.exists(os.path.join(cache_dir, "member_names.pkl")):
            with open(os.path.join(cache_dir, "member_names.pkl"), "rb") as f:
                member_names = pickle.load(f)
        cache_meta = {}
        if os.path.exists(os.path.join(cache_dir, "meta.pkl")):
            with open(os.path.join(cache_dir, "meta.pkl"), "rb") as f:
                cache_meta = pickle.load(f)
        # dcsync.pkl / dcshadow.pkl from older versions are ignored on purpose:
        # the previous heuristics flagged any 4662/5137 event (false positives).
        detection_state = None
        if os.path.exists(os.path.join(cache_dir, "detections.pkl")):
            with open(os.path.join(cache_dir, "detections.pkl"), "rb") as f:
                detection_state = pickle.load(f)
        with open(os.path.join(cache_dir, "date.pkl"), "rb") as f:
            starttime, endtime = pickle.load(f)
        sigma_results = []
    else:
        event_set = pd.DataFrame(index=[], columns=EVENT_COLUMNS)
        count_set = pd.DataFrame(index=[], columns=["dates", "eventid", "username"])
        ml_frame = pd.DataFrame(index=[], columns=["date", "user", "host", "id"])
        username_set = []
        domain_set = []
        admins = []
        domains = []
        ntmlauth = []
        deletelog = []
        policylist = []
        sigma_results = []
        addusers = {}
        delusers = {}
        addgroups = {}
        removegroups = {}
        sids = {}
        hosts = {}
        host_names = {}
        member_names = {}
        cache_meta = {}
        seen_records = {}
        detection_state = None
        starttime = None
        endtime = None

    engine = new_detection_engine()
    engine.import_state(detection_state)
    count = 0
    record_sum = 0

    if os.path.exists(cache_dir) is False:
        os.makedirs(cache_dir)
        logger.info("[+] make cache folder {0}.".format(cache_dir))

    if args.timezone:
        try:
            datetime.timezone(datetime.timedelta(hours=args.timezone))
            tzone = args.timezone
            logger.info("[+] Time zone is {0}.".format(args.timezone))
        except:
            logger.error("[!] Can't load time zone {0}.".format(args.timezone))
            sys.exit(1)
    else:
        tzone = 0

    # --add appends to the case cache: mixing time zones would shift one import against the other
    if cache_loaded:
        if "timezone" in cache_meta and cache_meta["timezone"] != tzone:
            logger.error("[!] This case was imported with time zone {0}; --add with time zone {1} would mix them. "
                         "Use -z {0} or import into a new case.".format(cache_meta["timezone"], tzone))
            sys.exit(1)
        if "timezone" not in cache_meta:
            logger.warning("[!] Case cache has no time zone (older version): make sure -z matches the earlier imports.")

    if args.fromdate:
        try:
            fdatetime = datetime.datetime.strptime(args.fromdate, "%Y-%m-%dT%H:%M:%S")
            logger.info("[+] Parse the EVTX from {0}.".format(fdatetime.strftime("%Y-%m-%d %H:%M:%S")))
        except:
            logger.error("[!] From date does not match format '%Y-%m-%dT%H:%M:%S'.")
            sys.exit(1)

    if args.todate:
        try:
            tdatetime = datetime.datetime.strptime(args.todate, "%Y-%m-%dT%H:%M:%S")
            logger.info("[+] Parse the EVTX to {0}.".format(tdatetime.strftime("%Y-%m-%d %H:%M:%S")))
        except:
            logger.error("[!] To date does not match format '%Y-%m-%dT%H:%M:%S'.")
            sys.exit(1)

    for evtx_file in evtx_list:
        if args.evtx:
            with open(evtx_file, "rb") as fb:
                fb_data = fb.read(8)
                if fb_data != EVTX_HEADER:
                    logger.error("[!] This file is not EVTX format {0}.".format(evtx_file))
                    sys.exit(1)

            # Count from chunk headers: list(parser.records()) rendered every record into memory
            # (tens of GB of RAM for a multi-GB EVTX) only to show a progress percentage.
            record_sum += evtx_record_count(evtx_file)

        if args.xmls:
            with open(evtx_file, "r", encoding="utf8", errors="ignore") as fb:
                fb_header = fb.read(6)
                if "<?xml" not in fb_header:
                    logger.error("[!] This file is not XML format {0}.".format(evtx_file))
                    sys.exit(1)
                for line in fb:
                    record_sum += line.count("<System>")

    logger.info("[+] Last record number is {0}.".format(record_sum))

    # Parse Event log
    logger.info("[+] Start parsing the EVTX file.")
    
    # Batch processing variables
    batch_size = 1000
    batch_events = []
    batch_ml_events = []
    batch_count_events = []
    # Batch DataFrames are collected and concatenated once after the loop.
    # Concatenating into the growing DataFrames on every batch copied all previous rows each time
    # (quadratic), so multi-GB logs got slower and slower as parsing advanced.
    event_parts = [event_set]
    ml_parts = [ml_frame]
    count_parts = [count_set]

    # Process files in chronological order: the sliding-window detections and the HMM sequences
    # assume time order, and an upload does not guarantee it.
    evtx_list = sort_by_first_event_time(evtx_list)

    event_id_set = set(EVENT_ID)
    sigma_id_set = set(sigma_eventids)
    wanted_ids = event_id_set | sigma_id_set | {1102}
    parse_errors = 0
    duplicates = 0
    # O(1) membership tests; the lists keep their order (timelines are indexed by position)
    # and their pickle format.
    username_seen = set(username_set)
    admins_seen = set(admins)
    domains_seen = set(domains)
    ntmlauth_seen = set(ntmlauth)
    domain_pairs_seen = set(map(tuple, domain_set))

    for evtx_file in evtx_list:
        logger.info("[+] Parse the EVTX file {0}.".format(evtx_file))

        for node, err, raw_eid in xml_records(evtx_file, wanted_ids):
            if err is not None:
                parse_errors += 1
                continue
            count += 1

            if not count % 100:
                sys.stdout.write("\r[+] Now loading {0} records.".format(count))
                sys.stdout.flush()

            if node is None:
                # EventID not used by LogonTracer, the rule engine or the Sigma rules
                continue
            eventid = int(node.xpath("/Event/System/EventID")[0].text)

            # The same event in two overlapping exports (or imported again with --add) must be
            # counted once: duplicates inflated counts, timelines, ChangeFinder and PageRank.
            # An event is marked as imported only once it passes the date filter, so a later --add
            # with a wider -f/-t range still imports the events this run left out.
            record_id = node.findtext("System/EventRecordID")
            seen_ids = None
            if record_id and record_id.strip().isdigit():
                seen_ids = seen_records.setdefault(node.findtext("System/Computer") or "-", set())
                record_id = int(record_id)
                if record_id in seen_ids:
                    duplicates += 1
                    continue

            if eventid in event_id_set or eventid in sigma_id_set:
                logtime = node.xpath("/Event/System/TimeCreated")[0].get("SystemTime")
                etime = convert_logtime(logtime, tzone)
                stime = datetime.datetime(*etime.timetuple()[:4])
                if args.fromdate or args.todate:
                    if args.fromdate and fdatetime > etime:
                        continue
                    # skip (not break): break only left the current file, and records are not
                    # guaranteed to be in time order
                    if args.todate and tdatetime < etime:
                        continue
                if seen_ids is not None:
                    seen_ids.add(record_id)

                if starttime is None:
                    starttime = stime
                elif starttime > etime:
                    starttime = stime

                if endtime is None:
                    endtime = stime
                elif endtime < etime:
                    endtime = stime

                event_data = node.xpath("/Event/EventData/Data")
                fields = event_fields(event_data)
                # Rule-based detections (DCSync, DCShadow, Kerberoasting, spraying, ...)
                engine.process(eventid, etime, fields)
                logintype = 0
                username = "-"
                domain = "-"
                ipaddress = "-"
                hostname = "-"
                status = "-"
                sid = "-"
                authname = "-"
                guid = "-"

                ###
                # Detect admin users
                #  EventID 4672: Special privileges assigned to new logon
                ###
                if eventid == 4672:
                    for data in event_data:
                        if data.get("Name") == "SubjectUserName" and data.text is not None and not re.search(UCHECK, data.text):
                            username = data.text.split("@")[0]
                            if username[-1:] not in "$":
                                username = username.lower() + "@"
                            else:
                                username = "-"
                    if username not in admins_seen and username != "-":
                        admins_seen.add(username)
                        admins.append(username)
                ###
                # Detect removed user account and added user account.
                #  EventID 4720: A user account was created
                #  EventID 4726: A user account was deleted
                ###
                elif eventid in [4720, 4726]:
                    for data in event_data:
                        if data.get("Name") == "TargetUserName" and data.text is not None and not re.search(UCHECK, data.text):
                            username = data.text.split("@")[0]
                            if username[-1:] not in "$":
                                username = username.lower() + "@"
                            else:
                                username = "-"
                    if eventid == 4720:
                        addusers[username] = etime.strftime("%Y-%m-%d %H:%M:%S")
                    else:
                        delusers[username] = etime.strftime("%Y-%m-%d %H:%M:%S")
                ###
                # Detect Audit Policy Change
                #  EventID 4719: System audit policy was changed
                ###
                elif eventid == 4719:
                    category = "-"
                    actor = fields.get("SubjectUserName") or "-"
                    for data in event_data:
                        if data.get("Name") == "SubjectUserName" and data.text is not None and not re.search(UCHECK, data.text):
                            username = data.text.split("@")[0]
                            if username[-1:] not in "$":
                                username = username.lower() + "@"
                            else:
                                username = "-"
                        if data.get("Name") == "CategoryId" and data.text is not None and re.search(r"\A%%\d{4}\Z", data.text):
                            category = data.text
                        if data.get("Name") == "SubcategoryGuid" and data.text is not None and re.search(r"\A{[\w\-]*}\Z", data.text):
                            guid = data.text
                    # 6th field: the raw actor, kept on the ID node even when it is a machine account
                    policylist.append([etime.strftime("%Y-%m-%d %H:%M:%S"), username, category, guid.lower(), _epoch(stime), actor])
                ###
                # Detect added users from specific group
                #  EventID 4728: A member was added to a security-enabled global group
                #  EventID 4732: A member was added to a security-enabled local group
                #  EventID 4756: A member was added to a security-enabled universal group
                ###
                elif eventid in [4728, 4732, 4756, 4729, 4733, 4757]:
                    record_group_change(eventid, fields, etime, addgroups, removegroups, member_names)
                # DCSync (4662) and DCShadow (5137/5141/4742) are evaluated by
                # engine.process() above (detection.py).
                ###
                # Parse logon logs
                #  EventID 4624: An account was successfully logged on
                #  EventID 4625: An account failed to log on
                #  EventID 4768: A Kerberos authentication ticket (TGT) was requested
                #  EventID 4769: A Kerberos service ticket was requested
                #  EventID 4776: The domain controller attempted to validate the credentials for an account
                ###
                elif eventid in GRAPH_EVENT_IDS:
                    logon = extract_logon(eventid, fields, node.findtext("System/Computer"))
                    if logon is not None:
                        username = logon["username"]
                        domain = logon["domain"]
                        ipaddress = logon["ipaddress"]
                        hostname = logon["hostname"]
                        # accumulate event data for batch processing
                        batch_events.append([eventid, logon["source"], username, logon["logintype"], logon["status"],
                                             logon["authname"], logon["servicename"], logon["ticketencryptiontype"],
                                             logon["substatus"], logon["subject"], _epoch(stime)])
                        # The HMM and ChangeFinder models only know the five original logon events.
                        if eventid in HMM_SYMBOLS:
                            batch_ml_events.append([etime.strftime("%Y-%m-%d %H:%M:%S"), username, logon["source"], eventid])
                            batch_count_events.append([stime.strftime("%Y-%m-%d %H:%M:%S"), eventid, username])

                        # Process batch when it reaches batch_size
                        if len(batch_events) >= batch_size:
                            event_parts.append(pd.DataFrame(batch_events, columns=EVENT_COLUMNS))
                            ml_parts.append(pd.DataFrame(batch_ml_events, columns=ml_frame.columns))
                            count_parts.append(pd.DataFrame(batch_count_events, columns=count_set.columns))
                            batch_events.clear()
                            batch_ml_events.clear()
                            batch_count_events.clear()

                        if domain != "-" and (username, domain) not in domain_pairs_seen:
                            domain_pairs_seen.add((username, domain))
                            domain_set.append([username, domain])

                        if username not in username_seen:
                            username_seen.add(username)
                            username_set.append(username)

                        if domain not in domains_seen and domain != "-":
                            domains_seen.add(domain)
                            domains.append(domain)

                        # never replace a real SID with the NULL SID (extract_logon drops it)
                        if logon["sid"] != "-":
                            sids[username] = logon["sid"]

                        if hostname != "-" and ipaddress != "-":
                            hosts[ipaddress] = hostname
                            host_names.setdefault(ipaddress, set()).add(hostname)

                        if logon["authname"] == "NTLM" and username not in ntmlauth_seen:
                            ntmlauth_seen.add(username)
                            ntmlauth.append(username)
                ###
                # Sigma rule detection
                ###
                if args.sigma:
                    if eventid in sigma_eventids:
                        for search_eid, detection_dict, sigma_title, sigma_details, sigma_level in sigma_rules:
                            if eventid in search_eid:
                                # Evaluate Sigma detection conditions
                                try:
                                    enriched_event_data = list(event_data)
                                    from lxml import etree as lxml_etree
                                    eventid_elem = lxml_etree.Element("Data")
                                    eventid_elem.set("Name", "EventID")
                                    eventid_elem.text = str(eventid)
                                    enriched_event_data.append(eventid_elem)
                                    
                                    if evaluate_sigma_condition(detection_dict, enriched_event_data):
                                        from lxml import etree as lxml_etree
                                        # Parse event XML into structured data
                                        event_xml_bytes = lxml_etree.tostring(node, encoding="utf-8")
                                        event_parsed = parse_event_xml(event_xml_bytes)
                                        
                                        sigma_results.append({
                                            "timestamp": etime.strftime("%Y-%m-%d %H:%M:%S"),
                                            "sigma_level": sigma_level,
                                            "sigma_title": sigma_title,
                                            "sigma_description": sigma_details,
                                            "event": event_parsed
                                        })
                                except Exception as e:
                                    logger.debug("[!] Error evaluating Sigma rule '{0}': {1}".format(sigma_title, str(e)))
                                    continue
                                
            ###
            # Detect the audit log deletion
            # EventID 1102: The audit log was cleared
            ###
            if eventid == 1102:
                logtime = node.xpath("/Event/System/TimeCreated")[0].get("SystemTime")
                etime = convert_logtime(logtime, tzone)
                # same -f/-t window as the other events (a clear outside it was still recorded)
                if (args.fromdate and fdatetime > etime) or (args.todate and tdatetime < etime):
                    continue
                if seen_ids is not None:
                    seen_ids.add(record_id)

                namespace = "http://manifests.microsoft.com/win/2004/08/windows/eventlog"
                user_data = node.xpath("/Event/UserData/ns:LogFileCleared/ns:SubjectUserName", namespaces={"ns": namespace})
                domain_data = node.xpath("/Event/UserData/ns:LogFileCleared/ns:SubjectDomainName", namespaces={"ns": namespace})
                # EventID 1102 from another provider has no LogFileCleared: record it with "-"
                # instead of raising IndexError and losing the whole import.
                user_text = user_data[0].text if user_data else None
                domain_text = domain_data[0].text if domain_data else None
                engine.process(1102, etime, {"SubjectUserName": user_text, "SubjectDomainName": domain_text})

                deletelog.append(etime.strftime("%Y-%m-%d %H:%M:%S"))
                if user_text is not None:
                    username = user_text.split("@")[0]
                    if username[-1:] not in "$":
                        deletelog.append(username.lower())
                    else:
                        deletelog.append("-")
                else:
                    deletelog.append("-")

                if domain_text is not None:
                    deletelog.append(domain_text)
                else:
                    deletelog.append("-")

    # Process remaining events in batches (final batch)
    if batch_events:
        batch_df = pd.DataFrame(batch_events, columns=EVENT_COLUMNS)
        batch_ml_df = pd.DataFrame(batch_ml_events, columns=ml_frame.columns)
        batch_count_df = pd.DataFrame(batch_count_events, columns=count_set.columns)
        
        event_parts.append(batch_df)
        ml_parts.append(batch_ml_df)
        count_parts.append(batch_count_df)
    event_set = pd.concat(event_parts, ignore_index=True)
    ml_frame = pd.concat(ml_parts, ignore_index=True)
    count_set = pd.concat(count_parts, ignore_index=True)
    del event_parts, ml_parts, count_parts
    logger.info("\n[+] Load finished.")
    logger.info("[+] Total Event log is {0}.".format(count))
    if parse_errors:
        logger.warning("[!] {0} record(s) could not be parsed (invalid XML) and were skipped.".format(parse_errors))
    if duplicates:
        logger.info("[+] {0} duplicate record(s) skipped (same Computer and EventRecordID already imported).".format(duplicates))
    if engine.late_events:
        logger.warning("[!] {0} event(s) were older than events already processed (files out of order or --add "
                       "with an older log). Window-based detections handle them, but review the import order.".format(engine.late_events))

    if not username_set or not len(event_set):
        logger.error("[!] This event log did not include logs to be visualized. Please check the details of the event log.")
        sys.exit(1)
    else:
        logger.info("[+] Filtered Event log is {0}.".format(len(event_set)))

    tohours = int((endtime - starttime).total_seconds() / 3600)

    # Create Event log cache files
    logger.info("[+] Create cache files.")
    pd.to_pickle(event_set, os.path.join(cache_dir, "event_set.pkl"))
    pd.to_pickle(count_set, os.path.join(cache_dir, "count_set.pkl"))
    pd.to_pickle(ml_frame, os.path.join(cache_dir, "ml_frame.pkl"))
    with open(os.path.join(cache_dir, "username_set.pkl"), "wb") as f:
        pickle.dump(username_set, f)
    with open(os.path.join(cache_dir, "domain_set.pkl"), "wb") as f:
        pickle.dump(domain_set, f)
    with open(os.path.join(cache_dir, "admins.pkl"), "wb") as f:
        pickle.dump(admins, f)
    with open(os.path.join(cache_dir, "domains.pkl"), "wb") as f:
        pickle.dump(domains, f)
    with open(os.path.join(cache_dir, "ntmlauth.pkl"), "wb") as f:
        pickle.dump(ntmlauth, f)
    with open(os.path.join(cache_dir, "deletelog.pkl"), "wb") as f:
        pickle.dump(deletelog, f)
    with open(os.path.join(cache_dir, "policylist.pkl"), "wb") as f:
        pickle.dump(policylist, f)
    with open(os.path.join(cache_dir, "addusers.pkl"), "wb") as f:
        pickle.dump(addusers, f)
    with open(os.path.join(cache_dir, "delusers.pkl"), "wb") as f:
        pickle.dump(delusers, f)
    with open(os.path.join(cache_dir, "addgroups.pkl"), "wb") as f:
        pickle.dump(addgroups, f)
    with open(os.path.join(cache_dir, "removegroups.pkl"), "wb") as f:
        pickle.dump(removegroups, f)
    with open(os.path.join(cache_dir, "sids.pkl"), "wb") as f:
        pickle.dump(sids, f)
    with open(os.path.join(cache_dir, "hosts.pkl"), "wb") as f:
        pickle.dump(hosts, f)
    with open(os.path.join(cache_dir, "seen_records.pkl"), "wb") as f:
        pickle.dump(seen_records, f)
    with open(os.path.join(cache_dir, "host_names.pkl"), "wb") as f:
        pickle.dump(host_names, f)
    with open(os.path.join(cache_dir, "member_names.pkl"), "wb") as f:
        pickle.dump(member_names, f)
    with open(os.path.join(cache_dir, "meta.pkl"), "wb") as f:
        pickle.dump({"timezone": tzone}, f)
    with open(os.path.join(cache_dir, "detections.pkl"), "wb") as f:
        pickle.dump(engine.export_state(), f)
    with open(os.path.join(cache_dir, "date.pkl"), "wb") as f:
        pickle.dump([starttime, endtime], f)

    # IP -> workstation name merge. Only the address column is rewritten (replace() on the whole frame
    # touched every column), and IPs seen with several names are kept as IP nodes.
    host_mapping, host_conflicts = build_host_mapping(hosts, host_names)
    if host_conflicts:
        logger.warning("[!] {0} IP address(es) were used by more than one host (DHCP/VPN reuse); they are kept as "
                       "IP nodes instead of being merged into one host.".format(len(host_conflicts)))
    if host_mapping:
        event_set["ipaddress"] = event_set["ipaddress"].replace(host_mapping)

    event_set_bydate = event_set
    event_set_bydate["count"] = event_set_bydate.groupby(EVENT_GROUP_KEYS + ["date"])["eventid"].transform("count")
    event_set_bydate = event_set_bydate.drop_duplicates()
    event_set = event_set.drop("date", axis=1)
    event_set["count"] = event_set.groupby(EVENT_GROUP_KEYS)["eventid"].transform("count")
    event_set = event_set.drop_duplicates()
    count_set["count"] = count_set.groupby(["dates", "eventid", "username"])["dates"].transform("count")
    count_set = count_set.drop_duplicates()
    domain_set_uniq = list(map(list, set(map(tuple, domain_set))))

    # Create Sigma scan results file
    if args.sigma:
        logger.info("[+] {0} event logs hit the Sigma rules.".format(len(sigma_results)))
        
        output_path = FPATH + "/static/" + SIGMA_RESULTS_FILE

        # --add: keep the hits of the files imported before (the list was reset when the cache was loaded)
        if cache_loaded and os.path.exists(output_path):
            try:
                with open(output_path, "r", encoding="utf8") as f:
                    previous = json.load(f)
                if isinstance(previous, list):
                    sigma_results = previous + sigma_results
                    logger.info("[+] Kept {0} Sigma hit(s) from earlier imports.".format(len(previous)))
            except (OSError, ValueError):
                logger.warning("[!] Could not read the earlier Sigma results; they will be replaced.")

        with open(output_path, 'w', encoding='utf8') as f:
            json.dump(sigma_results, f, ensure_ascii=False, indent=2)
        
        logger.info("[+] Created Sigma scan results file {0}.".format(output_path))

    # Learning event logs using Hidden Markov Model
    if host_mapping:
        ml_frame["host"] = ml_frame["host"].replace(host_mapping)
    ml_frame = ml_frame.sort_values(by="date")
    if args.learn:
        logger.info("[+] Learning event logs using Hidden Markov Model.")
        learnhmm(ml_frame, username_set, datetime.datetime(*starttime.timetuple()[:3]))

    # Accounts created/deleted or moved between groups without any logon still get a user node
    # (empty timeline, rank 0) so they appear in the graph and in "deleted or added users".
    extra_users = account_only_users(username_set, addusers, delusers, addgroups, removegroups, sids, member_names,
                                     flagged_users=engine.user_flags.keys())
    if extra_users:
        logger.info("[+] {0} account(s) with account or group changes or detections but no logon event added to the graph.".format(len(extra_users)))
        username_set = username_set + extra_users

    # Calculate ChangeFinder
    logger.info("[+] Calculate ChangeFinder.")
    timelines, detects, detect_cf = adetection(count_set, username_set, starttime, tohours)

    # Calculate Hidden Markov Model
    logger.info("[+] Calculate Hidden Markov Model.")
    detect_hmm = decodehmm(ml_frame, username_set, datetime.datetime(*starttime.timetuple()[:3]))

    # Calculate PageRank
    logger.info("[+] Calculate PageRank.")
    # host flags are keyed by the raw source (IP); map them to the node they were merged into
    ranks = pagerank(event_set, admins, detect_hmm, detect_cf, ntmlauth,
                     engine.high_severity_users() | {host_mapping.get(h, h) for h in engine.high_severity_hosts()})

    # Report rule-based detections (also those whose entity is not a graph node)
    for _user in sorted(engine.user_flags):
        logger.info("[+] Detection user {0}: {1}{2}".format(
            _user, engine.user_status(_user), "" if _user in ranks or _user in username_set else "(not in graph)"))
    for _host in sorted(engine.host_flags):
        _node = host_mapping.get(_host, _host)
        logger.info("[+] Detection host {0}: {1}{2}".format(
            _host, engine.host_status(_host),
            ("" if _node == _host else "(node {0})".format(_node)) if _node in ranks else "(not in graph)"))

    # Create node
    logger.info("[+] Creating a graph data.")

    try:
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        driver = GraphDatabase.driver(neo4j_uri, auth=(NEO4J_USER, NEO4J_PASSWORD))
        session = driver.session(database=case)
    except Exception as e:
        logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
        sys.exit(1)

    if cache_loaded:
        # The graph is rewritten below from the merged cache (old + new events), and the
        # Event/Group/Policy relationships use CREATE: writing over the previous graph
        # duplicated every relationship of the earlier imports. The cache is the source
        # of truth, so the case database is emptied first.
        logger.info("[+] --add: rebuilding the graph of case {0} from the merged cache.".format(case))
        neo4j_clear_database(session)

    if args.postes:
        # Parse Event log
        logger.info("[+] Start sending the ES.")
        
        # Import for Elasticsearch
        from elasticsearch import Elasticsearch
        from ssl import create_default_context

        # Create a new ES client
        if args.espassword and args.escafile:
            context = create_default_context(cafile=FPATH + ES_CAFILE)
            client = Elasticsearch(ES_SERVER, http_auth=(ES_USER, ES_PASSWORD), scheme="https", ssl_context=context)
        elif args.espassword:
            es_hosts = ES_USER + ":" + ES_PASSWORD + "@" + ES_SERVER
            client = Elasticsearch(hosts=[es_hosts])
        else:
            client = Elasticsearch(ES_SERVER)

        if client.indices.exists(index="logontracer-user-index") and client.indices.exists(index="logontracer-host-index") :
            logger.info("[+] Already created index mappings to ES.")
        else:
            create_map(client, "logontracer-host-index")
            create_map(client, "logontracer-user-index")
            logger.info("[+] Creating index mappings to ES.")

        es_timestamp = datetime.datetime.now().strftime('%Y-%m-%dT%H:%M:%S.%fZ')

    write_graph(session, event_set, event_set_bydate, username_set, admins, addusers, delusers, addgroups,
                removegroups, sids, host_mapping, domains, domain_set_uniq, timelines, detects, ranks, engine,
                starttime, endtime, deletelog, policylist, host_names=host_names, host_conflicts=host_conflicts,
                tohours=tohours,
                es_client=client if args.postes else None,
                es_timestamp=es_timestamp if args.postes else None)

# Parse from Elastic Search cluster
# Porting by 0xThiebaut
def parse_es(case):        
    event_set = pd.DataFrame(index=[], columns=EVENT_COLUMNS)
    count_set = pd.DataFrame(index=[], columns=["dates", "eventid", "username"])
    ml_frame = pd.DataFrame(index=[], columns=["date", "user", "host", "id"])
    username_set = []
    domain_set = []
    admins = []
    domains = []
    ntmlauth = []
    deletelog = []
    policylist = []
    addusers = {}
    delusers = {}
    addgroups = {}
    removegroups = {}
    sids = {}
    hosts = {}
    host_names = {}
    member_names = {}
    engine = new_detection_engine()
    count = 0
    starttime = None
    endtime = None
    fdatetime = None
    tdatetime = None

    if args.timezone:
        try:
            datetime.timezone(datetime.timedelta(hours=args.timezone))
            tzone = args.timezone
            logger.info("[+] Time zone is {0}.".format(args.timezone))
        except:
            logger.error("[!] Can't load time zone {0}.".format(args.timezone))
            sys.exit(1)

    else:
        tzone = 0

    if args.fromdate:
        try:
            fdatetime = datetime.datetime.strptime(args.fromdate, "%Y-%m-%dT%H:%M:%S")
            logger.info("[+] Search ES from {0}.".format(fdatetime.strftime("%Y-%m-%d %H:%M:%S")))
        except:
            logger.error("[!] From date does not match format '%Y-%m-%dT%H:%M:%S'.")
            sys.exit(1)

    if args.todate:
        try:
            tdatetime = datetime.datetime.strptime(args.todate, "%Y-%m-%dT%H:%M:%S")
            logger.info("[+] Search ES to {0}.".format(tdatetime.strftime("%Y-%m-%d %H:%M:%S")))
        except:
            logger.error("[!] To date does not match format '%Y-%m-%dT%H:%M:%S'.")
            sys.exit(1)
    # Parse Event log
    logger.info("[+] Start searching the ES.")
    
    # Import for Elasticsearch
    from elasticsearch import Elasticsearch
    from elasticsearch_dsl import Search, Q
    from ssl import create_default_context

    # Create a new ES client
    if args.espassword and args.escafile:
        context = create_default_context(cafile=FPATH + ES_CAFILE)
        client = Elasticsearch(ES_SERVER, http_auth=(ES_USER, ES_PASSWORD), scheme="https", ssl_context=context)
    elif args.espassword:
        es_hosts = ES_USER + ":" + ES_PASSWORD + "@" + ES_SERVER
        client = Elasticsearch(hosts=[es_hosts])
    else:
        client = Elasticsearch(ES_SERVER)

    # Create the search
    s = Search(using=client, index=ES_INDEX)

    if fdatetime or tdatetime:
        filter = {"format": "epoch_millis"}
        if fdatetime:
            filter["gte"] = int(fdatetime.timestamp() * 1000)
        if tdatetime:
            filter["lt"] = int(tdatetime.timestamp() * 1000)
        s = s.filter("range", **{'@timestamp': filter})

    # Split the prefix
    parts = ES_PREFIX.strip(".")
    if len(parts) > 0:
        parts = parts.split(".")
    else:
        parts = []
    # Search for any event in EVENT_ID
    parts.append("event_id")
    field = ".".join(parts)
    parts.pop()
    queries = [Q("term", **{field:1102})]
    for event_id in EVENT_ID:
        queries.append(Q("term", **{field:event_id}))
    query = Q("bool",
              should=queries,
              minimum_should_match=1)
    s = s.query(query)

    event_rows = []
    ml_rows = []
    count_rows = []
    username_seen = set()
    domain_pairs_seen = set()

    # Execute the search
    for hit in s.scan():
        event = hit
        prefixed = True
        for part in parts:
            if hasattr(event, part):
                event = getattr(event, part)
            else:
                prefixed = False
                break

        if not prefixed:
            print("Skipping unexpected event...")
            continue

        count += 1
        eventid = event.event_id

        if not count % 100:
            sys.stdout.write("\r[+] Now loading {0} records.".format(count))
            sys.stdout.flush()

        if eventid in EVENT_ID:
            logtime = hit["@timestamp"].replace("T", " ").split(".")[0]
            etime = convert_logtime(logtime, tzone)

            stime = datetime.datetime(*etime.timetuple()[:4])

            if starttime is None:
                starttime = stime
            elif starttime > etime:
                starttime = stime

            if endtime is None:
                endtime = stime
            elif endtime < etime:
                endtime = stime

            # winlogbeat event_data -> same shape as EVTX <Data Name=...> elements
            try:
                _raw_fields = event.event_data.to_dict()
            except AttributeError:
                _raw_fields = {}
            fields = {k: (None if v is None else str(v)) for k, v in _raw_fields.items()}
            event_data = [_FieldData(k, v) for k, v in fields.items()]
            engine.process(eventid, etime, fields)

            logintype = 0
            username = "-"
            domain = "-"
            ipaddress = "-"
            hostname = "-"
            status = "-"
            sid = "-"
            authname = "-"
            guid = "-"

            ###
            # Detect admin users
            #  EventID 4672: Special privileges assigned to new logon
            ###
            if eventid == 4672:
                username = event.event_data.SubjectUserName.split("@")[0]
                if username[-1:] not in "$":
                    username = username.lower() + "@"
                else:
                    username = "-"
                if username not in admins and username != "-":
                    admins.append(username)
            ###
            # Detect removed user account and added user account.
            #  EventID 4720: A user account was created
            #  EventID 4726: A user account was deleted
            ###
            elif eventid in [4720, 4726]:
                username = _graph_user(fields.get("TargetUserName"))
                if eventid == 4720:
                    addusers[username] = etime.strftime("%Y-%m-%d %H:%M:%S")
                else:
                    delusers[username] = etime.strftime("%Y-%m-%d %H:%M:%S")
            ###
            # Detect Audit Policy Change
            #  EventID 4719: System audit policy was changed
            ###
            elif eventid == 4719:
                # fields instead of attribute access: a missing field raised AttributeError and stopped the import
                actor = fields.get("SubjectUserName") or "-"
                username = _graph_user(actor)
                category = fields.get("CategoryId") or "-"
                guid = (fields.get("SubcategoryGuid") or "-").lower()
                policylist.append([etime.strftime("%Y-%m-%d %H:%M:%S"), username, category, guid, _epoch(stime), actor])
            ###
            # Detect added users from specific group
            #  EventID 4728: A member was added to a security-enabled global group
            #  EventID 4732: A member was added to a security-enabled local group
            #  EventID 4756: A member was added to a security-enabled universal group
            ###
            elif eventid in [4728, 4732, 4756, 4729, 4733, 4757]:
                record_group_change(eventid, fields, etime, addgroups, removegroups, member_names)
            # DCSync / DCShadow: evaluated by engine.process() above (detection.py).
            ###
            # Parse logon logs
            #  EventID 4624: An account was successfully logged on
            #  EventID 4625: An account failed to log on
            #  EventID 4768: A Kerberos authentication ticket (TGT) was requested
            #  EventID 4769: A Kerberos service ticket was requested
            #  EventID 4776: The domain controller attempted to validate the credentials for an account
            ###
            elif eventid in GRAPH_EVENT_IDS:
                logon = extract_logon(eventid, fields, getattr(event, "computer_name", None))
                if logon is not None:
                    username = logon["username"]
                    domain = logon["domain"]
                    ipaddress = logon["ipaddress"]
                    hostname = logon["hostname"]
                    # Rows are collected and turned into DataFrames once after the loop: a pd.concat per
                    # event copied the whole frame every time (quadratic in the number of events).
                    event_rows.append([eventid, logon["source"], username, logon["logintype"], logon["status"],
                                       logon["authname"], logon["servicename"], logon["ticketencryptiontype"],
                                       logon["substatus"], logon["subject"], _epoch(stime)])
                    if eventid in HMM_SYMBOLS:
                        ml_rows.append([etime.strftime("%Y-%m-%d %H:%M:%S"), username, logon["source"], eventid])
                        count_rows.append([stime.strftime("%Y-%m-%d %H:%M:%S"), eventid, username])

                    if domain != "-" and (username, domain) not in domain_pairs_seen:
                        domain_pairs_seen.add((username, domain))
                        domain_set.append([username, domain])

                    if username not in username_seen:
                        username_seen.add(username)
                        username_set.append(username)

                    if domain not in domains and domain != "-":
                        domains.append(domain)

                    if logon["sid"] != "-":
                        sids[username] = logon["sid"]

                    if hostname != "-" and ipaddress != "-":
                        hosts[ipaddress] = hostname
                        host_names.setdefault(ipaddress, set()).add(hostname)

                    if logon["authname"] == "NTLM" and username not in ntmlauth:
                        ntmlauth.append(username)

        ###
        # Detect the audit log deletion
        # EventID 1102: The audit log was cleared
        ###
        if eventid == 1102:
            logtime = hit["@timestamp"]
            etime = convert_logtime(logtime, tzone)
            deletelog.append(etime.strftime("%Y-%m-%d %H:%M:%S"))

            user_data = getattr(event, "user_data", None)
            engine.process(1102, etime, {"SubjectUserName": getattr(user_data, "SubjectUserName", None)})
            if user_data is not None and hasattr(user_data, "SubjectUserName"):
                username = user_data.SubjectUserName.split("@")[0]
                if username[-1:] not in "$":
                    deletelog.append(username.lower())
                else:
                    deletelog.append("-")
            else:
                deletelog.append("-")

            if user_data is not None and hasattr(user_data, "SubjectDomainName"):
                deletelog.append(user_data.SubjectDomainName)
            else:
                deletelog.append("-")

    if event_rows:
        event_set = pd.concat([event_set, pd.DataFrame(event_rows, columns=EVENT_COLUMNS)], ignore_index=True)
        ml_frame = pd.concat([ml_frame, pd.DataFrame(ml_rows, columns=ml_frame.columns)], ignore_index=True)
        count_set = pd.concat([count_set, pd.DataFrame(count_rows, columns=count_set.columns)], ignore_index=True)
    print("\n[+] Load finished.")
    logger.info("[+] Total Event log is {0}.".format(count))

    if not username_set or not len(event_set):
        logger.error("[!] This event log did not include logs to be visualized. Please check the details of the event log.")
        sys.exit(1)
    else:
        logger.info("[+] Filtered Event log is {0}.".format(len(event_set)))

    tohours = int((endtime - starttime).total_seconds() / 3600)

    # IP -> workstation name merge. Only the address column is rewritten (replace() on the whole frame
    # touched every column), and IPs seen with several names are kept as IP nodes.
    host_mapping, host_conflicts = build_host_mapping(hosts, host_names)
    if host_conflicts:
        logger.warning("[!] {0} IP address(es) were used by more than one host (DHCP/VPN reuse); they are kept as "
                       "IP nodes instead of being merged into one host.".format(len(host_conflicts)))
    if host_mapping:
        event_set["ipaddress"] = event_set["ipaddress"].replace(host_mapping)
    event_set_bydate = event_set
    event_set_bydate["count"] = event_set_bydate.groupby(EVENT_GROUP_KEYS + ["date"])["eventid"].transform("count")
    event_set_bydate = event_set_bydate.drop_duplicates()
    event_set = event_set.drop("date", axis=1)
    event_set["count"] = event_set.groupby(EVENT_GROUP_KEYS)["eventid"].transform("count")
    event_set = event_set.drop_duplicates()
    count_set["count"] = count_set.groupby(["dates", "eventid", "username"])["dates"].transform("count")
    count_set = count_set.drop_duplicates()
    domain_set_uniq = list(map(list, set(map(tuple, domain_set))))

    # Learning event logs using Hidden Markov Model
    if host_mapping:
        ml_frame["host"] = ml_frame["host"].replace(host_mapping)
    ml_frame = ml_frame.sort_values(by="date")
    if args.learn:
        logger.info("[+] Learning event logs using Hidden Markov Model.")
        learnhmm(ml_frame, username_set, datetime.datetime(*starttime.timetuple()[:3]))

    # Accounts created/deleted or moved between groups without any logon still get a user node
    # (empty timeline, rank 0) so they appear in the graph and in "deleted or added users".
    extra_users = account_only_users(username_set, addusers, delusers, addgroups, removegroups, sids, member_names,
                                     flagged_users=engine.user_flags.keys())
    if extra_users:
        logger.info("[+] {0} account(s) with account or group changes or detections but no logon event added to the graph.".format(len(extra_users)))
        username_set = username_set + extra_users

    # Calculate ChangeFinder
    logger.info("[+] Calculate ChangeFinder.")
    timelines, detects, detect_cf = adetection(count_set, username_set, starttime, tohours)

    # Calculate Hidden Markov Model
    logger.info("[+] Calculate Hidden Markov Model.")
    detect_hmm = decodehmm(ml_frame, username_set, datetime.datetime(*starttime.timetuple()[:3]))

    # Calculate PageRank
    logger.info("[+] Calculate PageRank.")
    # host flags are keyed by the raw source (IP); map them to the node they were merged into
    ranks = pagerank(event_set, admins, detect_hmm, detect_cf, ntmlauth,
                     engine.high_severity_users() | {host_mapping.get(h, h) for h in engine.high_severity_hosts()})

    # Report rule-based detections (also those whose entity is not a graph node)
    for _user in sorted(engine.user_flags):
        logger.info("[+] Detection user {0}: {1}{2}".format(
            _user, engine.user_status(_user), "" if _user in ranks or _user in username_set else "(not in graph)"))
    for _host in sorted(engine.host_flags):
        _node = host_mapping.get(_host, _host)
        logger.info("[+] Detection host {0}: {1}{2}".format(
            _host, engine.host_status(_host),
            ("" if _node == _host else "(node {0})".format(_node)) if _node in ranks else "(not in graph)"))

    # Create node
    logger.info("[+] Creating a graph data.")

    try:
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        driver = GraphDatabase.driver(neo4j_uri, auth=(NEO4J_USER, NEO4J_PASSWORD))
        session = driver.session(database=case)
    except Exception as e:
        logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
        sys.exit(1)

    if args.postes:
        # Parse Event log
        logger.info("[+] Start sending the ES.")

        if client.indices.exists(index="logontracer-user-index") and client.indices.exists(index="logontracer-host-index") :
            logger.info("[+] Already created index mappings to ES.")
        else:
            create_map(client, "logontracer-host-index")
            create_map(client, "logontracer-user-index")
            logger.info("[+] Creating index mappings to ES.")

        es_timestamp = datetime.datetime.now().strftime('%Y-%m-%dT%H:%M:%S.%fZ')

    write_graph(session, event_set, event_set_bydate, username_set, admins, addusers, delusers, addgroups,
                removegroups, sids, host_mapping, domains, domain_set_uniq, timelines, detects, ranks, engine,
                starttime, endtime, deletelog, policylist, host_names=host_names, host_conflicts=host_conflicts,
                tohours=tohours,
                es_client=client if args.postes else None,
                es_timestamp=es_timestamp if args.postes else None)

# AI Settings page
@app.route('/ai-settings', methods=['GET', 'POST'])
@http_request_logging
@login_required(role="ADMIN")
def ai_settings():
    """AI Settings page"""
    form = AISettingForm()
    if OFFLINE_MODE:
        form.llm_provider.choices = [('ollama', 'Ollama (Local LLM)')]
    
    # Get current settings
    current_setting = AISetting.query.first()
    if not current_setting:
        current_setting = AISetting(
            llm_provider='ollama' if OFFLINE_MODE else os.environ.get('LOGONTRACER_LLM_PROVIDER', 'openai').lower(),
            llm_base_url=os.environ.get('OLLAMA_BASE_URL', 'http://ollama:11434/v1'),
            ollama_model=os.environ.get('OLLAMA_MODEL', 'gpt-oss:20b'),
            ollama_context_length=_env_int('OLLAMA_CONTEXT_LENGTH', 32768),
            ollama_keep_alive=os.environ.get('OLLAMA_KEEP_ALIVE', '30m'),
            max_completion_tokens=_env_int('LOGONTRACER_MAX_COMPLETION_TOKENS', 8000),
            temperature=_env_float('LOGONTRACER_TEMPERATURE', 0),
            agent_max_iterations=_env_int('LOGONTRACER_AGENT_MAX_ITERATIONS', 10)
        )
        db.session.add(current_setting)
        db.session.commit()
    
    if request.method == 'GET':
        # Populate form with current settings
        form.ai_enabled.data = current_setting.ai_enabled
        form.llm_provider.data = getattr(current_setting, 'llm_provider', 'openai')
        if OFFLINE_MODE:
            form.llm_provider.data = 'ollama'
        form.openai_model.data = current_setting.openai_model
        form.llm_base_url.data = getattr(current_setting, 'llm_base_url', 'http://ollama:11434/v1')
        form.ollama_model.data = getattr(current_setting, 'ollama_model', 'gpt-oss:20b')
        form.ollama_context_length.data = getattr(current_setting, 'ollama_context_length', 32768)
        form.ollama_keep_alive.data = getattr(current_setting, 'ollama_keep_alive', '30m')
        form.max_completion_tokens.data = current_setting.max_completion_tokens
        form.temperature.data = current_setting.temperature
        form.agent_max_iterations.data = current_setting.agent_max_iterations
        form.response_language.data = current_setting.response_language
    
    if form.validate_on_submit():
        # Update settings from form
        current_setting.ai_enabled = form.ai_enabled.data
        current_setting.llm_provider = 'ollama' if OFFLINE_MODE else form.llm_provider.data
        if OFFLINE_MODE:
            current_setting.openai_api_key = None
        elif form.openai_api_key.data:
            # empty field = keep the stored key
            current_setting.openai_api_key = form.openai_api_key.data
        current_setting.openai_model = form.openai_model.data
        current_setting.llm_base_url = form.llm_base_url.data
        current_setting.ollama_model = form.ollama_model.data
        current_setting.ollama_context_length = form.ollama_context_length.data
        current_setting.ollama_keep_alive = form.ollama_keep_alive.data
        current_setting.max_completion_tokens = form.max_completion_tokens.data
        current_setting.temperature = form.temperature.data
        current_setting.agent_max_iterations = form.agent_max_iterations.data
        current_setting.response_language = form.response_language.data
        current_setting.updated_at = utc_now_naive()
        
        try:
            db.session.commit()
            flash('AI settings have been updated successfully.', 'success')
        except Exception as e:
            db.session.rollback()
            flash(f'Error updating AI settings: {str(e)}', 'error')
            
        return redirect(url_for('ai_settings'))
    
    return render_template('ai_settings.html', form=form, current_setting=current_setting, offline_mode=OFFLINE_MODE)

def main():
    if NEO4J_PASSWORD in ("password", "neo4j"):
        # Only a fixed message: never log the value (or anything derived from it).
        logger.warning("[!] The default Neo4j password is in use. Set the LOGONTRACER_NEO4J_PASSWORD "
                       "environment variable (or config.yml) before exposing LogonTracer to a network.")

    if not has_neo4j:
        logger.error("[!] neo4j driver must be installed for this script.")
        sys.exit(1)

    if not has_evtx:
        logger.error("[!] evtx must be installed for this script.")
        sys.exit(1)

    if not has_lxml:
        logger.error("[!] lxml must be installed for this script.")
        sys.exit(1)

    if not has_numpy:
        logger.error("[!] numpy must be installed for this script.")
        sys.exit(1)

    if not has_changefinder:
        logger.error("[!] changefinder must be installed for this script.")
        sys.exit(1)

    if not has_pandas:
        logger.error("[!] pandas must be installed for this script.")
        sys.exit(1)

    if not has_hmmlearn:
        logger.error("[!] hmmlearn must be installed for this script.")
        sys.exit(1)

    if not has_sklearn:
        logger.error("[!] scikit-learn must be installed for this script.")
        sys.exit(1)

    if not has_es:
        logger.error("[!] elasticsearch-dsl must be installed for this script.")
        sys.exit(1)

    if not has_git:
        logger.error("[!] GitPython must be installed for this script.")
        sys.exit(1)

    if not has_sigma:
        logger.error("[!] sigma must be installed for this script.")
        sys.exit(1)
    
    # Import Neo4j modules
    from neo4j import GraphDatabase
    from neo4j.exceptions import ClientError, ServiceUnavailable, AuthError, ConfigurationError
    
    try:
        neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
        driver = GraphDatabase.driver(neo4j_uri, auth=(NEO4J_USER, NEO4J_PASSWORD))
        # Test connection
        with driver.session() as session:
            result = session.run("RETURN 1")
            result.single()
        logger.info("[+] Successfully connected to Neo4j Database.")
    except Exception as e:
        logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
        sys.exit(1)

    logger.info("[+] Script start. {0}".format(datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S")))

    try:
        # Get Neo4j version info
        with driver.session() as session:
            result = session.run("CALL dbms.components() YIELD name, versions")
            for record in result:
                if record["name"] == "Neo4j Kernel":
                    logger.info("[+] Neo4j version {0}".format(record["versions"][0]))
                    break
    except:
        logger.warning("[!] Can't get Neo4j version.")

    case = create_database(driver, CASE_NAME)

    if args.create_user and args.create_password:
        if args.role:
            role = args.role
        else:
            role = "reader"
        create_neo4j_user(driver, args.create_user, args.create_password, role)

    if args.delete_user:
        delete_neo4j_user(driver, args.delete_user)

    if args.run:
        try:
            app.run(threaded=True, host=WEB_HOST, port=WEB_PORT)
        except:
            logger.error("[!] Can't runnning web application.")
            sys.exit(1)

    # Delete database data
    if args.delete:
        try:
            neo4j_uri = "bolt://" + NEO4J_SERVER + ":" + NEO4J_PORT
            delete_driver = GraphDatabase.driver(neo4j_uri, auth=(NEO4J_USER, NEO4J_PASSWORD))
            with delete_driver.session(database=case) as session:
                neo4j_clear_database(session)
            delete_driver.close()
        except Exception as e:
            logger.error("[!] Can't connect Neo4j Database: {0}".format(str(e)))
            sys.exit(1)

        logger.info("[+] Delete all nodes and relationships from this Neo4j database.")

        cache_dir = os.path.join(CACHE_ROOT, case)
        if os.path.exists(cache_dir):
            shutil.rmtree(cache_dir)
            logger.info("[+] Delete cache folder {0}.".format(cache_dir))

    # Sigma-only scan mode (does not require Neo4j processing)
    if args.sigma_only:
        if not args.evtx and not args.xmls:
            logger.error("[!] --sigma-only requires -e (EVTX file) or -x (XML file) option.")
            sys.exit(1)
        
        # Determine Sigma rules path
        if args.sigma_rules_path:
            sigma_rules_path = args.sigma_rules_path
            if not sigma_rules_path.startswith('/'):
                sigma_rules_path = os.path.join(FPATH, sigma_rules_path)
        else:
            sigma_rules_path = os.path.join(FPATH, 'sigma')
        
        # Get timezone
        timezone = args.timezone if args.timezone else 0
        
        # Get file list
        evtx_files = args.evtx if args.evtx else args.xmls
        
        # Run Sigma scan
        sigma_results = sigma_scan_evtx(evtx_files, sigma_rules_path, timezone)
        
        # Save results
        output_path = FPATH + "/static/" + SIGMA_RESULTS_FILE
        with open(output_path, 'w', encoding='utf8') as f:
            json.dump(sigma_results, f, ensure_ascii=False, indent=2)
        
        logger.info("[+] Sigma scan results saved to {0}".format(output_path))
        logger.info("[+] Script end. {0}".format(datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S")))
        sys.exit(0)

    if args.evtx:
        for evtx_file in args.evtx:
            if not os.path.isfile(evtx_file):
                logger.error("[!] Can't open file {0}.".format(evtx_file))
                sys.exit(1)
        parse_evtx(args.evtx, case)

    if args.xmls:
        for xml_file in args.xmls:
            if not os.path.isfile(xml_file):
                logger.error("[!] Can't open file {0}.".format(xml_file))
                sys.exit(1)
        parse_evtx(args.xmls, case)

    if args.es:
        parse_es(case)

    logger.info("[+] Script end. {0}".format(datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S")))


if __name__ == "__main__":
    main()
