from collections import OrderedDict
import itertools
import json
import logging
import os.path
import re
import socket
import subprocess
from pathlib import Path

import tldextract
from tlslite.constants import GroupName
from tlslite.handshakesettings import HandshakeSettings
from tlslite.messages import (ClientHello, ClientKeyShareExtension,
                              ECPointFormatsExtension,
                              RenegotiationInfoExtension, SNIExtension,
                              SessionTicketExtension,
                              SignatureAlgorithmsExtension,
                              SupportedGroupsExtension,
                              SupportedVersionsExtension)
from tlslite.tlsconnection import TLSConnection

import utils.remove_duplicates
from modules.compliance.configuration.apache_configuration import ApacheConfiguration
from modules.compliance.configuration.configuration_base import ConfigurationMaker
from modules.compliance.configuration.nginx_configuration import NginxConfiguration
from modules.compliance.configuration.ebpf_configuration import EbpfConfiguration
from modules.compliance.wrappers.certificateparser import CertificateParser
from modules.compliance.wrappers.conditionparser import ConditionParser
from modules.compliance.wrappers.db_reader import Database
from modules.configuration.configuration_base import OpenSSL
from modules.server.wrappers.testssl import Testssl
from utils.ciphersuites import get_1_3_ciphers
from utils.database import get_standardized_level
from utils.globals import DEFAULT_COLUMNS
from utils.loader import load_configuration
from utils.logger import Logger
from utils.mitigations import MitigationLoader
from utils.prune import pruner
from utils.validation import Validator

# Configs from the tls-compliance-dataset repository
from configs import sheets_mapping, different_names_pos, has_numeric_id


def convert_signature_algorithm(sig_alg: str) -> str:
    """
    This function is needed to convert the input from testssl to make it compatible with the requirements database
    """
    if "RSA+" in sig_alg:
        sig_alg = sig_alg.replace("RSA+", "rsa_pkcs1_")
    sig_alg = sig_alg.replace("-", "_").replace("+", "_").lower()
    if "brainpool" in sig_alg:
        hash_len = sig_alg[-3:]
        sig_alg = sig_alg.replace("brainpool", f"brainpoolP{hash_len}r1tls13")
    elif sig_alg.startswith("ml_dsa_"):
        sig_alg = sig_alg.replace("ml_dsa_", "mldsa", 1)
    elif "ecdsa" in sig_alg:
        # for ECDSA+SHA1 and ECDSA+SHA224 there is no ecdsa_secp<bits>r1_sha<bits> form
        hash_name = sig_alg.split("_")[-1]
        if hash_name in ("sha1", "sha224"):
            sig_alg = f"ecdsa_{hash_name}"
        else:
            sig_alg = sig_alg.replace(
                "ecdsa", f"ecdsa_secp{hash_name[-3:]}r1").replace("512", "521", 1)
    return sig_alg


class Compliance:
    report_config = load_configuration(
        "special_configs", "configs/compliance/")
    evaluations_mapping = load_configuration(
        "evaluations_mapping", "configs/compliance/")

    def __init__(self):
        self.hostname = ""
        self.hostname_and_port = ""
        self._openssl_version = ""
        self._custom_guidelines = {}
        self._apache = False
        self._ebpf = False
        # legacy vs security level switch
        self._security = True
        self._input_dict = {}
        self._database_instance = Database()
        self._logging = Logger("Compliance module")
        self._last_data = {}
        self._output_dict = {}
        self._user_configuration = {}
        self._certificate_index = "1"
        self.sheet_columns = self.prepare_sheet_columns()

        self.misc_fields = load_configuration(
            "misc_fields", "configs/compliance/")
        self._validator = Validator()
        self._condition_parser = ConditionParser(self._user_configuration)
        self.test_ssl = Testssl()
        self._config_class = None
        self._database_instance.input(["Guideline"])
        self._guidelines = [name[0].upper()
                            for name in self._database_instance.output()]
        self._alias_parser = AliasParser()
        self._certificate_parser = CertificateParser()
        self._cert_sig_algs = [el[0] for el in self._database_instance.run(tables=["CertificateSignature"],
                                                                           columns=["name"])]
        self._cert_sig_algs.append("rsassa-pss")
        self._configuration_maker = ConfigurationMaker(
            "apache", self._openssl_version)
        self._openssl = OpenSSL()
        self._ciphers_converter = load_configuration(
            "openssl_to_iana", "configs/compliance/")
        self._user_configuration_types = load_configuration(
            "user_conf_types", "configs/compliance/generate/")
        self.oakley_mapping = load_configuration(
            "oakley_mapping", "configs/compliance/")
        self.enable_optional_guideline = load_configuration(
            "enable_optional", "configs/compliance/")
        self._type_converter = {
            "dict": dict,
            "list": list,
            "set": set,
        }
        # This is used in the check_year function to disable entries that are not valid anymore
        self.level_flipper = {
            "must": "must not",
            "recommended": "not recommended",
            "optional": "not recommended"
        }
        self._cert_key_filters = load_configuration(
            "cert_key_filters", "configs/compliance/")
        self._sigalg_hash_mapping = load_configuration(
            "sigalg_hash_mapping", "configs/compliance/")
        self.valid_keysize = False
        self.tls1_3_ciphers = get_1_3_ciphers()
        self._no_psk = None
        self._guidelines_string = ""
        self.dump_folder = "./testssl_dumps"
        self._ml_keysizes = {
            "44": 1312,
            "65": 1952,
            "87": 2592
        }

    def prepare_sheet_columns(self):
        resulting_dict = {}
        columns_base = DEFAULT_COLUMNS
        for guideline in different_names_pos:
            columns_nums = different_names_pos[guideline]
            guideline = sheets_mapping[guideline]
            resulting_dict[guideline] = {}
            resulting_dict[guideline]["name_columns"] = [
                i for i in range(columns_nums[1])]
            guideline_columns = self._database_instance.run(
                tables=[], raw=f"PRAGMA table_info({guideline});")
            column_names = [column[1] for column in guideline_columns]
            column_names = column_names[column_names.index("name"):]
            resulting_dict[guideline]["columns"] = column_names + \
                columns_base[1:]
        return resulting_dict

    @staticmethod
    def level_to_use(levels, security):
        """
        Given two evaluations returns true if the first one wins, false otherwise.

        :param levels: list of evaluations to be checked
        :type levels: list
        :return: the standard which wins
        :rtype: int
        """
        # If a level is not mapped it can be considered as a Not mentioned
        security_mapping = "security" if security else "legacy"
        if not levels:
            raise IndexError("Levels list is empty")
        first_value = Compliance.evaluations_mapping.get(
            security_mapping, {}).get(get_standardized_level(levels[0]), 4)
        best = 0
        for i, el in enumerate(levels[1:]):
            evaluation_value = Compliance.evaluations_mapping.get(
                security_mapping, {}).get(get_standardized_level(el), 4)
            if first_value > evaluation_value:
                # +1 is needed because the first element is ignored
                best = i + 1
        # if they have the same value first wins
        return best

    def input(self, **kwargs):
        """
        Set the input parameters

        :param kwargs: input parameters
        :type kwargs: dict

        :Keyword Arguments:
            * *guidelines* (``str``) -- string containing the names of the guidelines that should be checked in the form: guideline_version1_version2 in the case of multiple guidelines they should be comma separated
            * *actual_configuration_path* (``str``) -- The configuration to check, not needed if generating
            * *hostname* (``str``) -- Hostname on which testssl should be used
            * *apache* (``bool``) -- Default to True, if false nginx will be used
            * *config_output* (``str``) -- The path and name of the output file
            * *custom_guidelines* (``dict``) -- dictionary with form: { sheet : {guideline: name: {"level":level}}
        """
        actual_configuration = kwargs.get("actual_configuration_path")
        port = kwargs.get("port", "")
        port = ":" + port if port else ""
        self.hostname = kwargs.get("hostname")
        self._apache = kwargs.get("apache", False)
        self._ebpf = kwargs.get("ebpf", False)
        self._security = kwargs.get("security", True)
        use_cache = kwargs.get("use_cache", False)
        clean = kwargs.get("clean", False)
        output_file = kwargs.get("output_config")
        custom_guidelines: str = kwargs.get("custom_guidelines", "")
        self._validator.string(custom_guidelines)
        if custom_guidelines:
            if not os.path.isfile(custom_guidelines):
                raise FileNotFoundError(
                    f"Custom guidelines file {self._custom_guidelines} not found")
            with open(custom_guidelines, "r") as f:
                self._custom_guidelines = json.load(f)
            self._custom_guidelines = {
                k.lower(): v for k, v in self._custom_guidelines.items()}

        guidelines_string = kwargs.get("guidelines")
        self._guidelines_string = guidelines_string
        openssl_version = kwargs.get("openssl_version")
        ignore_openssl = kwargs.get("ignore_openssl")
        self._no_psk = kwargs.get("no_psk", False)
        self._certificate_index = kwargs.get("certificate_index", "1")

        if isinstance(self._certificate_index, int):
            self._certificate_index = str(self._certificate_index)
        if ignore_openssl and ignore_openssl[0]:
            self._openssl_version = "3.5.6"
            self._logging.info("Using the latest LTS OpenSSL release: 3.5.6")
        elif openssl_version:
            self._openssl_version = openssl_version[0]
        if self._openssl_version not in self._configuration_maker.signature_algorithms:
            if openssl_version is None:
                self._logging.warning(
                    f"OpenSSL version not provided, using 3.5.6")
            else:
                self._logging.warning(
                    f"OpenSSL version {openssl_version[0]} is not supported, using 3.5.6")
            self._openssl_version = "3.5.6"
        self._configuration_maker.set_openssl_version(self._openssl_version)

        # guidelines evaluation
        self._validator.string(guidelines_string)
        guidelines_list = guidelines_string.split(",") if "," in guidelines_string \
            else [guidelines_string]
        sheets_to_check = self._alias_parser.get_sheets_to_check(
            guidelines_list, self._custom_guidelines)
        self._validator.dict(sheets_to_check)
        if actual_configuration and self._validator.string(actual_configuration):
            try:
                self._config_class = ApacheConfiguration(
                    actual_configuration, self._openssl_version)
            except Exception as e:
                self._logging.debug(
                    f"Couldn't parse config as apache: {e}\ntrying with nginx..."
                )
                self._config_class = NginxConfiguration(
                    actual_configuration, openssl_version=self._openssl_version)
            if (isinstance(self._config_class, ApacheConfiguration) and
                    "VirtualHost" not in self._config_class.configuration.keys()):
                self._config_class = NginxConfiguration(
                    actual_configuration, openssl_version=self._openssl_version)
            self._config_class.get_conf_data(self._user_configuration)
            # Without the certificate it is only possible to check a subset of the guidelines
            check_only = ["Protocol", "CipherSuite", "Extension", "Groups"]
            self._logging.info(
                "Using a configuration file to check the guidelines, only the following sheets will be checked: "
                f"{', '.join(check_only)}"
            )
            to_remove = []
            for sheet in sheets_to_check.keys():
                if sheet not in check_only:
                    to_remove.append(sheet)
            for sheet in to_remove:
                del sheets_to_check[sheet]

        elif self.hostname and self._validator.string(self.hostname) and self.hostname != "placeholder":
            test_ssl_output = {}
            if not os.path.isdir(self.dump_folder):
                os.mkdir(self.dump_folder)
            file_hostname = self.hostname.replace(":", "_").replace("/", "_")
            file_path = f"{self.dump_folder}/testssl_output-{file_hostname}.json"
            if clean and os.path.isfile(file_path):
                os.remove(file_path)
            if use_cache and os.path.isfile(file_path):
                with open(file_path, "r") as f:
                    test_ssl_output = json.load(f)
            extraction = tldextract.extract(self.hostname)
            if extraction.suffix:
                actual_hostname = extraction.domain + "." + extraction.suffix
                if extraction.subdomain:
                    actual_hostname = extraction.subdomain + "." + actual_hostname
            else:
                actual_hostname = self.hostname
            # port here has already : appended
            self.hostname_and_port = actual_hostname + port
            if not test_ssl_output:
                test_ssl_output = self.test_ssl.run(
                    **{"hostname": self.hostname_and_port, "one": True, "args": ["-e", "-E", "-s", "-f", "-p", "-g", "-S", "-p", "-h", "-U", "--openssl-timeout", "60", "--socket-timeout", "60"]})
                if use_cache:
                    with open(file_path, "w") as f:
                        json.dump(test_ssl_output, f, indent=4)
            failed = 0
            reason = ""
            for key in test_ssl_output:
                if test_ssl_output[key].get("scanProblem") and test_ssl_output[key]["scanProblem"].get(
                        "severity") == "FATAL":
                    failed += 1
                    self._logging.warning(
                        f"Testssl failed to perform the analysis on {key}")
                    reason = "Reason: " + \
                        test_ssl_output[key]["scanProblem"].get(
                            "finding", "No reason provided")
                elif test_ssl_output[key].get("scanTime", {}).get("finding", "") == "Scan interrupted":
                    failed += 1
                    self._logging.warning(
                        f"Testssl scan interrupted on {key}")
                    reason = "Reason: scan interrupted"
            if failed == len(test_ssl_output):
                self._output_dict = {
                    "error": "Testssl failed to perform the analysis. " + reason}
                self.output()
            self.prepare_testssl_output(test_ssl_output)
        if output_file and self._validator.string(output_file):
            if self._apache:
                self._config_class = ApacheConfiguration(
                    openssl_version=self._openssl_version)
            elif self._ebpf:
                self._config_class = EbpfConfiguration(
                    openssl_version=self._openssl_version)
            else:
                self._config_class = NginxConfiguration(
                    openssl_version=self._openssl_version)
            self._config_class.set_out_file(Path(output_file))
        self._input_dict = kwargs
        self._input_dict["sheets_to_check"] = sheets_to_check

    # To override
    def _worker(self, sheets_to_check, hostname):
        """
        :param sheets_to_check: dict of sheets that should be checked in the form: sheet:{protocol, version_of_protocol}
        :type sheets_to_check: dict

        :return: processed results
        :rtype: dict

        :raise  NotImplementedError:
        """
        raise NotImplementedError("This method should be reimplemented")

    def run(self, **kwargs):
        self.input(**kwargs)
        self._worker(self._input_dict["sheets_to_check"], self.hostname)
        return self.output()

    def output(self):
        file_path = None
        if logging.getLogger().level == logging.DEBUG:
            file_hostname = self.hostname.replace(":", "_").replace("/", "_")
            file_path = f"{self.dump_folder}/report_{file_hostname}_{self._guidelines_string}.json"
            with open(file_path, "w") as f:
                for category in self._output_dict:
                    if category == "error":
                        continue
                    if self._output_dict[category].get("guidelines"):
                        self._output_dict[category]["guidelines"] = list(
                            self._output_dict[category]["guidelines"])
                json.dump(self._output_dict, f, indent=4)
        if not self._output_dict.get("error"):
            self.prune_output()
            self._set_sheets_level()
            if logging.getLogger().level == logging.DEBUG:
                file_hostname = self.hostname.replace(":", "_").replace("/", "_")
                with open(file_path, "r") as f:
                    actual_report = json.load(f)
                for sheet in actual_report:
                    sheet_level = self._output_dict[sheet].get("sheet_level", "")
                    actual_report[sheet]["sheet_level"] = sheet_level
                with open(file_path, "w") as f:
                    json.dump(actual_report, f, indent=4)
            self._prepare_output()
        return self._output_dict.copy()

    def _set_sheets_level(self):
        for sheet in self._output_dict:

            # check if the sheet is compliant
            requirements_tuples = [(entry, self._output_dict[sheet][entry]["level"], self._output_dict[sheet][entry]["compliant"])
                                   for entry in self._output_dict[sheet] if isinstance(self._output_dict[sheet][entry], dict)]
            sheet_level = "Not compliant"
            all_recommended = all(compliant and level == "RECOMMENDED" for _, level, compliant in requirements_tuples) or \
                not [level for _, level,
                     _ in requirements_tuples if level == "RECOMMENDED"]
            all_not_recommended = all(compliant and level == "NOT RECOMMENDED" for _, level, compliant in requirements_tuples) or \
                not [level for _, level,
                     _ in requirements_tuples if level == "NOT RECOMMENDED"]
            any_recommended = any(compliant and level == "RECOMMENDED" for _, level, compliant in requirements_tuples) or \
                not [level for _, level,
                     _ in requirements_tuples if level == "RECOMMENDED"]
            not_recommended_count = self._output_dict[sheet].get(
                "not_recommended_count", 0)
            any_not_recommended = len([compliant and level == "NOT RECOMMENDED" for _,
                                      level, compliant in requirements_tuples]) <= not_recommended_count
            must_violations = any([not compliant and level in [
                                  "MUST", "MUST NOT"] for _, level, compliant in requirements_tuples])
            all_info = all([level == "INFO" for _, level,
                           _ in requirements_tuples])
            current_sheet_level = self._output_dict[sheet].get(
                "sheet_level", "")

            if not must_violations:
                if all_info:
                    sheet_level = "Fully compliant"
                elif all_recommended:
                    if all_not_recommended:
                        sheet_level = "Fully compliant"
                    elif any_not_recommended:
                        sheet_level = "Partially compliant"
                    else:
                        sheet_level = "Not compliant"
                else:
                    if any_recommended:
                        if all_not_recommended:
                            sheet_level = "Compliant"
                        elif any_not_recommended:
                            sheet_level = "Partially compliant"
                        else:
                            sheet_level = "Not compliant"
                    else:
                        if all_not_recommended:
                            sheet_level = "Compliant"
                        elif any_not_recommended:
                            sheet_level = "Partially compliant"
                        else:
                            sheet_level = "Not compliant"
            # print(f"Sheet {sheet} level: {sheet_level}, current level: {current_sheet_level}")
            levels_priority = ["Not compliant",
                               "Partially compliant", "Compliant", "Fully compliant", ""]
            if levels_priority.index(sheet_level) < levels_priority.index(current_sheet_level):
                self._output_dict[sheet]["sheet_level"] = sheet_level

    def _prepare_output(self):
        for sheet in self._output_dict:
            if self._output_dict[sheet].get("placeholder"):
                continue
            to_append = {
                "Apache": "",
                "nginx": ""
            }
            mitigation = MitigationLoader().load_mitigation("Compliance_" + sheet)
            guidelines = ", ".join(self._output_dict[sheet]["guidelines"])
            mitigation["Entry"]["Description"] = mitigation["Entry"]["Description"].format(sheet=sheet,
                                                                                           guidelines=guidelines)
            textual = mitigation["Entry"]["Mitigation"]["Textual"]
            total_string_apache = total_string_nginx = "<code>"
            conf_instructions = mitigation["#ConfigurationInstructions"]

            remove_add = True
            if self._output_dict[sheet]["entries_add"]:
                add_string = "<br/>- {name} {action} according to {source}"
                add_list = []
                total_string_apache, total_string_nginx = self.format_output_string(add_string, sheet,
                                                                                    conf_instructions,
                                                                                    total_string_apache,
                                                                                    total_string_nginx,
                                                                                    "entries_add",
                                                                                    add_list,
                                                                                    to_append)
                # this is necessary to avoid having an extra empty line
                if add_list:
                    textual = textual.format(add="".join(
                        add_list), remove="{remove}", notes="{notes}")
                    remove_add = False
            if remove_add:
                # remove the line that contains {add}
                lines = textual.split("<br/>")
                textual = "<br/>".join(
                    [line for line in lines if "{add}" not in line])
            # if self._output_dict[sheet].get("only_total_string_add"):
            #     # remove the first line from Textual
            #     textual = "<br/>".join(lines[1:])
            if self._output_dict[sheet]["entries_remove"]:
                remove_string = "<br/>- {name} {action} according to {source}"
                remove_list = []
                total_string_apache, total_string_nginx = self.format_output_string(remove_string, sheet,
                                                                                    conf_instructions,
                                                                                    total_string_apache,
                                                                                    total_string_nginx,
                                                                                    "entries_remove",
                                                                                    remove_list,
                                                                                    to_append)
                textual = textual.replace(
                    "{add}<br/>{remove}", "{add}{remove}")
                textual = textual.format(
                    remove="".join(remove_list), notes="{notes}")
            else:
                # remove the line that contains {remove}
                lines = textual.split("<br/>")
                textual = "<br/>".join(
                    [line for line in lines if "{remove}" not in line])
            if self._output_dict[sheet]["notes"]:
                notes_string = "<br/>{name}"
                notes_list = []
                total_string_apache, total_string_nginx = self.format_output_string(notes_string, sheet,
                                                                                    conf_instructions,
                                                                                    total_string_apache,
                                                                                    total_string_nginx,
                                                                                    "notes",
                                                                                    notes_list,
                                                                                    to_append)
                textual = textual.format(notes="".join(notes_list))
            else:
                # remove the line that contains {notes}
                lines = textual.split("<br/>")
                textual = "<br/>".join(
                    [line for line in lines if "{notes}" not in line])
            textual = textual.replace(":<br/><br/>", ":<br/>", 1)
            mitigation["Entry"]["Mitigation"]["Textual"] = textual
            if total_string_apache != "<code>":
                if conf_instructions["mode"].startswith("standard"):
                    total_string_apache += ";</code>"
                else:
                    total_string_apache = total_string_apache.replace(
                        "<code>", "", 1)
                mitigation["Entry"]["Mitigation"]["Apache"] = mitigation["Entry"]["Mitigation"]["Apache"].format(
                    total_string=total_string_apache)
            if total_string_nginx != "<code>":
                if conf_instructions["mode"].startswith("standard"):
                    total_string_nginx += ";</code>"
                else:
                    total_string_nginx = total_string_nginx.replace(
                        "<code>", "", 1)
                mitigation["Entry"]["Mitigation"]["nginx"] = mitigation["Entry"]["Mitigation"]["nginx"].format(
                    total_string=total_string_nginx)
            # TODO clean the dictionary before adding mitigation
            if conf_instructions.get("openssl_dependency"):
                mitigation = self._handle_openssl_dependency(
                    conf_instructions, mitigation)
            mitigation["Entry"]["Mitigation"]["Apache"] += to_append.get(
                "Apache")
            mitigation["Entry"]["Mitigation"]["nginx"] += to_append.get(
                "nginx")
            if not len(self._output_dict[sheet]["entries_add"]) and \
                not len(self._output_dict[sheet]["entries_remove"]) and \
                    mitigation["Entry"]["Mitigation"]["Textual"].count("<br/>") > 1:
                mitigation["Entry"]["Mitigation"]["Textual"] = "<br/>".join(
                    mitigation["Entry"]["Mitigation"]["Textual"].split("<br/>")[1:])
            self.remove_duplicates_from_mitigation(mitigation, "<br/>")
            self._output_dict[sheet]["mitigation"] = mitigation

    def _handle_openssl_dependency(self, conf_instructions, mitigation):
        for version in conf_instructions["openssl_dependency"]:
            operator, check_version = version.split(" ")
            add_openssl_text = False
            if "=" in operator and self._openssl_version == check_version:
                add_openssl_text = True
            operator = operator.replace("=", "")
            if operator == "<" and self._openssl.less_than(self._openssl_version, check_version):
                add_openssl_text = True
            elif operator == ">" and self._openssl.greater_than(self._openssl_version, check_version):
                add_openssl_text = True
            if add_openssl_text:
                mitigation["Entry"]["Mitigation"]["Textual"] += conf_instructions["openssl_dependency"][
                    version].get("Textual", "")
                mitigation["Entry"]["Mitigation"]["Apache"] += conf_instructions["openssl_dependency"][
                    version].get("Apache", "")
                mitigation["Entry"]["Mitigation"]["nginx"] += conf_instructions["openssl_dependency"][
                    version].get("nginx", "")
        return mitigation

    def remove_duplicates_from_mitigation(self, mitigation, line_sep):
        for key in mitigation["Entry"]["Mitigation"]:
            if isinstance(mitigation["Entry"]["Mitigation"][key], str):
                # this is needed to avoid removing duplicate notes that are added to the textual mitigation, since they are added with a <br/>&nbsp;&nbsp; at the beginning
                mitigation["Entry"]["Mitigation"][key] = mitigation["Entry"]["Mitigation"][key].replace(
                    "<br/>&nbsp;&nbsp;", "&nbsp;2637611841&nbsp;")
                mitigation["Entry"]["Mitigation"][key] = utils.remove_duplicates.remove_duplicates(
                    mitigation["Entry"]["Mitigation"][key], line_sep)
                mitigation["Entry"]["Mitigation"][key] = mitigation["Entry"]["Mitigation"][key].replace(
                    "{total_string}", "No snippet available")
                mitigation["Entry"]["Mitigation"][key] = mitigation["Entry"]["Mitigation"][key].replace(
                    "&nbsp;2637611841&nbsp;", "<br/>&nbsp;&nbsp;")

    def get_filters(self, sheet):
        cert_keys = self.get_cert_key_types()
        filters = set()
        filters_dict = self._cert_key_filters.get(sheet, {})
        generating = isinstance(self, Generator)
        for key_type in filters_dict:
            # If multiple key_types have the same filter they should be comma separated
            if "," in key_type:
                key_types = key_type.split(",")
                if not any([key in cert_keys for key in key_types]):
                    filters.add(filters_dict[key_type])
            elif key_type == "PSK" and not self._no_psk:
                pass
            elif key_type not in cert_keys and not generating:
                filters.add(filters_dict[key_type])
        # While generating there are no Certificate information so the filters are not needed
        if not filters or (len(filters) == len(filters_dict) and generating):
            return ""
        return "WHERE " + " AND ".join(filters)

    def format_output_string(self, string, sheet, conf_instructions, total_string_apache, total_string_nginx,
                             entries_key, strings_list, to_append):
        source = ""
        for entry in self._output_dict[sheet][entries_key]:
            source = self._output_dict[sheet][entry]["source"]
            entry_name, _ = self._configuration_maker.perform_post_actions(
                conf_instructions, entry, source)
            level = self._output_dict[sheet][entry]["level"].lower()
            # Standard mode, take all the entries and add them to the total_string
            if conf_instructions["mode"].startswith("standard"):
                # The usage of post actions is needed to fix the entries of some of the sheets
                total_string_apache += conf_instructions["connector"] + conf_instructions[level].replace("name",
                                                                                                         entry_name)
                total_string_nginx += conf_instructions["connector"] + conf_instructions[level].replace("name",
                                                                                                        entry_name)
            # Standard mode but there are additional information for some entries
            if conf_instructions["mode"] == "standard_with_specific":
                if conf_instructions.get(entry):
                    to_append["Apache"] += conf_instructions[entry]["Apache"]
                    to_append["nginx"] += conf_instructions[entry]["nginx"]

            if not self._output_dict[sheet][entry].get("total_string_only"):
                if conf_instructions["mode"] == "specific_mitigation":
                    string = conf_instructions.get(entry, "")
                    if conf_instructions.get(entry + "_config"):
                        total_string_apache += "<br/>" + \
                            conf_instructions[entry + "_config"]["Apache"]
                        total_string_nginx += "<br/>" + \
                            conf_instructions[entry + "_config"]["nginx"]
                        total_string_apache = total_string_apache.format(
                            level=self._output_dict[sheet][entry]["level"],
                            guideline=self._output_dict[sheet][entry]["source"])
                        total_string_nginx = total_string_nginx.format(
                            level=self._output_dict[sheet][entry]["level"],
                            guideline=self._output_dict[sheet][entry]["source"])
                # This case is needed because the notes don't have the action and source fields
                if entries_key == "notes":
                    if "{action}" in string:
                        string = string.split("{action}")[0].strip()
                    tmp_string = string.format(name=entry_name)
                else:
                    tmp_string = string.format(name=entry_name,
                                               action=self._output_dict[sheet][entry]["action"],
                                               source=self._output_dict[sheet][entry]["source"],
                                               level=self._output_dict[sheet][entry]["level"],
                                               guideline=self._output_dict[sheet][entry]["source"])
                if self._output_dict[sheet][entry].get("notes"):
                    tmp_string += "<br/>&nbsp;&nbsp;" + \
                        self._output_dict[sheet][entry]["notes"]
                tmp_string, _ = self._configuration_maker.perform_post_actions(
                    conf_instructions, tmp_string, source)
                if sheet == "Groups":
                    if "/" in entry_name:
                        tmp_string = re.sub(
                            "/ (.*?) ", "(also appearing as \\1) ", tmp_string)
                strings_list.append(tmp_string)
        total_string_apache, _ = self._configuration_maker.perform_post_actions(conf_instructions, total_string_apache,
                                                                                source,
                                                                                "actions_on_final_string")
        total_string_nginx, _ = self._configuration_maker.perform_post_actions(conf_instructions, total_string_nginx,
                                                                               source,
                                                                               "actions_on_final_string")

        connector = conf_instructions.get("connector", None)
        if connector:
            connector_length = len(connector)
            # the 6 is added because total_string starts with <code>
            if total_string_apache[6:connector_length + 6] == conf_instructions["connector"]:
                total_string_apache = total_string_apache.replace(
                    conf_instructions["connector"], "", 1)
            if total_string_nginx[6:connector_length + 6] == conf_instructions["connector"]:
                total_string_nginx = total_string_nginx.replace(
                    conf_instructions["connector"], "", 1)
        return total_string_apache, total_string_nginx

    def prune_output(self):
        to_remove = set()
        remove_sheets = set()
        if self.valid_keysize:
            for entry in self._output_dict["KeyLengths"]["entries_add"]:
                # If there is a valid keylength pair all the certificate ones can be removed
                if "DH" not in entry:
                    to_remove.add(entry)
            for entry in to_remove:
                del self._output_dict["KeyLengths"][entry]
                self._output_dict["KeyLengths"]["entries_add"].remove(entry)
            to_remove = set()
        for sheet in self._output_dict:
            for note in self._output_dict[sheet]["notes"]:
                if not self._output_dict[sheet][note].get("notes") or \
                        note in self._output_dict[sheet]["entries_add"] or note in \
                        self._output_dict[sheet]["entries_remove"]:
                    to_remove.add(note)
            count = 0

            for entry in self._output_dict[sheet]["entries_add"]:
                if self._output_dict[sheet][entry].get("total_string_only"):
                    count += 1
            if count == len(self._output_dict[sheet]["entries_add"]):
                self._output_dict[sheet]["only_total_string_add"] = True

            for entry in to_remove:
                if entry not in self._output_dict[sheet]["entries_add"] and entry not in \
                        self._output_dict[sheet]["entries_remove"]:
                    del self._output_dict[sheet][entry]
                self._output_dict[sheet]["notes"].remove(entry)
            to_remove = set()
            no_add = self._output_dict[sheet]["entries_add"].__len__() == 0 or \
                self._output_dict[sheet].get("only_total_string_add")
            if no_add and not \
                    self._output_dict[sheet]["entries_remove"] and not \
                    self._output_dict[sheet]["notes"]:
                remove_sheets.add(sheet)
        for sheet in remove_sheets:
            self._output_dict[sheet] = {
                "placeholder": "No entries to show"
            }
            # del self._output_dict[sheet]

    def _add_certificate_signature_algorithm(self, alg):
        """
        Adds the passed algorithm to the CertificateSignature field after parsing it.
        :param alg: the algorithm to add
        :return: a list containing the parsed algorithms
        """
        to_return = []
        if isinstance(alg, str):
            alg = [alg]
        for sig_alg in alg:
            if sig_alg.lower() not in self._cert_sig_algs:
                self._logging.warning(
                    f"Signature algorithm {sig_alg} not found in the database")
            to_return.append(sig_alg)
            self._user_configuration["CertificateSignature"].add(
                sig_alg.lower())
        return to_return

    @staticmethod
    def find_cert_index(field: str):
        if "#" in field:
            # In the case of multiple certificates the intermediate certificates have 2 numbers
            groups = re.match(r".*(\d+).*(\d)|.*(\d+)", field).groups()
            groups = [el for el in groups if el]
            return "_".join(groups)
        else:
            return "1"

    def prepare_testssl_output(self, test_ssl_output):
        # all the necessary field are initialized here
        for field in self._user_configuration_types:
            data_structure = self._user_configuration_types.get(field)
            # this final step is needed to convert from string to data_structure
            # by using a dict is possible avoid using eval
            self._user_configuration[field] = self._type_converter.get(
                data_structure, dict)()

        supported_sigalgs = []

        for site in test_ssl_output:
            for field in test_ssl_output[site]:
                actual_dict = test_ssl_output[site][field]
                # Each protocol has its own field
                if (field.startswith("SSL") or field.startswith("TLS")) and field[3] != "_":
                    # Standardization to have it compliant with the database
                    new_version_name = field.replace("_", ".").replace(
                        "v", " ").replace("TLS1", "TLS 1")
                    if new_version_name[-2] != '.':
                        new_version_name += ".0"
                    # The protocols may appear both as supported and not supported, so they are saved in a dictionary
                    # with a boolean associated to the protocol to know if it is supported or not
                    self._user_configuration["Protocol"][new_version_name] = "not" not in actual_dict["finding"]

                # All the ciphers appear in different fields whose form is cipher_%x%
                elif field.startswith("cipher") and "x" in field:
                    value = actual_dict.get("finding", "")
                    if " " in value:
                        # Only the last part of the line is the actual cipher
                        value = value.split(" ")[-1]
                        value = self._ciphers_converter.get(value, value)
                        self._user_configuration["CipherSuite"].add(value)
                        if "SHA" in value:
                            # If the cipher contains SHA it is possible to extract the hashing algorithm used for the cipher
                            hash_alg = value.split("SHA")[-1][:3]
                            if hash_alg:
                                self._user_configuration["Hash"].add(
                                    "sha" + hash_alg)

                elif field == "FS_ciphers":
                    value = actual_dict.get("finding", "")
                    if " " in value:
                        for cipher in value.split(" "):
                            # Only the last part of the line is the actual cipher
                            cipher = self._ciphers_converter.get(
                                cipher, cipher)
                            self._user_configuration["CipherSuite"].add(cipher)
                    else:
                        cipher = self._ciphers_converter.get(value, value)
                        self._user_configuration["CipherSuite"].add(cipher)

                elif field == "TLS_extensions":
                    entry = actual_dict["finding"]
                    entry = entry.replace("' '", ",").replace("'", "")
                    extensions: list = entry.split(",")
                    extensions_pairs = {}
                    for ex in extensions:
                        # the [1] is the iana code
                        tokens = ex.split("/#")
                        if len(tokens) > 1:
                            extensions_pairs[tokens[1]
                                             ] = tokens[0].lower().replace(" ", "_").replace("-", "_")
                    self._user_configuration["Extension"] = extensions_pairs

                # From the certificate signature algorithm is possible to extract both CertificateSignature and Hash
                elif field.startswith("cert_Algorithm") or field.startswith("cert_signatureAlgorithm"):
                    tokens = actual_dict["finding"].split(" ")
                    sig_alg = tokens[-1]
                    hash_alg = tokens[0]
                    # sometimes the hashing algorithm comes first, so they must be switched
                    if sig_alg.startswith("SHA"):
                        sig_alg, hash_alg = hash_alg, sig_alg
                    sig_alg = self._add_certificate_signature_algorithm(sig_alg)[
                        0]
                    sig_alg_cert = convert_signature_algorithm(
                        f"{sig_alg}+{hash_alg.upper()}")
                    self._user_configuration["SignatureAlgsCertificate"].add(
                        sig_alg_cert)
                    self._user_configuration["Hash"].add(hash_alg.lower())
                    cert_index = self.find_cert_index(field)
                    if not self._user_configuration["Certificate"].get(cert_index):
                        self._user_configuration["Certificate"][cert_index] = {
                        }
                    self._user_configuration["Certificate"][cert_index]["SigAlg"] = sig_alg

                elif field.startswith("cert_keySize"):
                    # the first two tokens (after doing a space split) are the Key Algorithm and its key size
                    element_to_add = actual_dict["finding"].split(" ")[:2]
                    if element_to_add[1][:2] == "Ed":
                        # The key size of Ed25519 and Ed448 is fixed, so it is not specified in the finding, but it can be inferred from the name of the algorithm
                        element_to_add[1] = 256 if "25519" in element_to_add[0] else 456
                    elif element_to_add[1].startswith("ML"):
                        element_to_add[1] = self._ml_keysizes.get(
                            element_to_add[1][:2], element_to_add[1])
                    else:
                        element_to_add[1] = int(element_to_add[1])
                    # *ecdsa*|*ecPublicKey* -> EC in testssl.sh output
                    if element_to_add[0] == "EC":
                        element_to_add[0] = "ECDSA"
                    self._user_configuration["KeyLengths"].add(
                        tuple(element_to_add))
                    cert_index = self.find_cert_index(field)
                    if not self._user_configuration["Certificate"].get(cert_index):
                        self._user_configuration["Certificate"][cert_index] = {
                        }
                    self._user_configuration["Certificate"][cert_index]["KeyAlg"] = element_to_add[0]
                elif field == "DH_groups":
                    finding = actual_dict["finding"]
                    groups = finding.split(
                        " ") if " " in finding and not "Oakley" in finding else [finding]
                    for group in groups:
                        matches = re.match(r"[^\d]+(\d+)", group)
                        if "Oakley" in group:
                            group_id = group.split(" ")[-1]
                            bits = self.oakley_mapping.get(group_id)
                            if bits:
                                self._user_configuration["KeyLengths"].add(
                                    ("DH", bits))
                                self._user_configuration["Groups"].append(
                                    group)
                        elif matches:
                            length = matches.groups()[0]
                            self._user_configuration["KeyLengths"].add(
                                ("DH", int(length)))
                            if "(" in finding:
                                # This naming is needed to be compliant with the database entry
                                self._user_configuration["Groups"].append(
                                    f"{length}-long DH")
                            else:
                                self._user_configuration["Groups"].append(
                                    group)

                elif field == "FS_KEMs":
                    finding = actual_dict["finding"]
                    if finding.startswith("No "):
                        continue
                    kems = finding.split(" ")
                    for kem in kems:
                        self._user_configuration["Groups"].append(kem)

                # The field FS_TLS_12_sig_algs contains the signature algorithms that can be used for Forward secrecy.
                # For more details https://github.com/drwetter/testssl.sh/issues/2440
                elif field[-11:] == "12_sig_algs":
                    finding = actual_dict["finding"]
                    elements = finding.split(" ")
                    hashes = []
                    signatures = []
                    for el in elements:
                        # The ones with the '-' inside are the ones for TLS 1.3.
                        if "-" not in el and "+" in el:
                            # The entries are SigAlg+HashAlg
                            tokens = el.split("+")
                            # RSASSA-PSS is a subset of RSA
                            hashes.append(tokens[1].lower())
                        signatures.append(convert_signature_algorithm(el))
                    # self._add_certificate_signature_algorithm(signatures)
                    self._user_configuration["Hash"].update(hashes)
                    self._user_configuration["Signature"].update(signatures)
                    self._user_configuration["Signature_12"].update(signatures)
                    self._user_configuration["SignatureAlgsCertificate"].update(
                        signatures)
                    supported_sigalgs.extend(elements)

                # From TLS 1.3 the signature algorithms are different from the previous versions.
                # So they are saved in a different field of the configuration dictionary.
                elif field[-11:] == "13_sig_algs":
                    finding = actual_dict["finding"]
                    if finding:
                        values_raw = finding.split(
                            " ") if " " in finding else [finding]
                        values = [convert_signature_algorithm(
                            sig) for sig in values_raw]
                        self._user_configuration["Signature"].update(values)
                        self._user_configuration["Signature_13"].update(values)
                        self._user_configuration["SignatureAlgsCertificate"].update(
                            values)
                        supported_sigalgs.extend(values_raw)

                # The supported groups are available as a list in this field
                elif field[-12:] == "ECDHE_curves":
                    values = actual_dict["finding"].split(" ") if " " in actual_dict["finding"] \
                        else [actual_dict["finding"]]
                    # secp256r1 is the same as prime256v1, it also happens with the 192 version
                    values = [re.sub(r"prime(\d+)v1", r"secp\1r1", val)
                              for val in values]
                    for val in values:
                        bits = re.match(r".*?(\d+)", val)
                        if bits:
                            bits = bits.groups()[0]
                            # The curve X25519 has a keysize of 256bits
                            if bits == "25519":
                                bits = "256"
                            self._user_configuration["KeyLengths"].add(
                                ("ECDH", int(bits)))
                    self._user_configuration["Groups"].extend(values)

                # The transparency field describes how the transparency is handled in each certificate.
                # https://developer.mozilla.org/en-US/docs/Web/Security/Certificate_Transparency (for the possibilities)
                elif "transparency" in field:
                    # the index is basically the certificate number
                    index = self.find_cert_index(field)
                    self._user_configuration["Transparency"][index] = actual_dict["finding"]

                elif field.startswith("cert_chain_of_trust"):
                    # the index is basically the certificate number
                    index = self.find_cert_index(field)
                    self._user_configuration["TrustedCerts"][index] = actual_dict["finding"]

                elif (field == "cert" or re.match(r"cert <(?:cert|hostCert)#\d+>", field)) or \
                        (field == "intermediate_cert" or re.match(r"intermediate_cert <#\d+>", field)):

                    cert_index = self.find_cert_index(field)
                    if field.startswith("int"):
                        cert_index = "int_" + cert_index
                    if not self._user_configuration["Certificate"].get(cert_index):
                        self._user_configuration["Certificate"][cert_index] = {
                        }
                    if not self._user_configuration["CertificateExtensions"].get(cert_index):
                        self._user_configuration["CertificateExtensions"][cert_index] = {
                        }
                    cert_data = self._certificate_parser.run(
                        actual_dict["finding"])
                    for entry in cert_data:
                        if entry == "Extensions":
                            self._user_configuration["CertificateExtensions"][cert_index] = cert_data[entry]
                        else:
                            self._user_configuration["Certificate"][cert_index][entry] = cert_data[entry]
                    # this should happen only with RSAPSS
                    if not self._user_configuration["Certificate"][cert_index].get("KeyAlg"):
                        self._user_configuration["Certificate"][cert_index]["KeyAlg"] = cert_data["SigAlgName"]
                        if cert_data["SigAlgName"] in ["RSASSA-PSS", "rsassaPss"]:
                            self._user_configuration["CertificateSignature"].add(
                                "rsa")
                            self._user_configuration["KeyLengths"].add(
                                ("RSA", cert_data["KeySize"]))

                elif "OCSP_stapling" in field:
                    cert_index = self.find_cert_index(field)
                    if field.startswith("int"):
                        cert_index = "int_" + cert_index
                    if not self._user_configuration["Certificate"].get(cert_index):
                        self._user_configuration["Certificate"][cert_index] = {
                        }
                    self._user_configuration["Certificate"][cert_index]["OCSP Stapling"] = "not" not in actual_dict["finding"]

                elif "cert_ocspURL" in field:
                    cert_index = self.find_cert_index(field)
                    if field.startswith("int"):
                        cert_index = "int_" + cert_index
                    if not self._user_configuration["Certificate"].get(cert_index):
                        self._user_configuration["Certificate"][cert_index] = {
                        }
                    finding = actual_dict.get("finding", "--")
                    self._user_configuration["Certificate"][cert_index]["OCSP"] = finding != "--"

                elif field in self.misc_fields:
                    self._user_configuration["Misc"][self.misc_fields[field]
                                                     ] = "not" not in actual_dict["finding"]
                elif field == "fallback_SCSV":
                    self._user_configuration["fallback_SCSV"] = actual_dict["finding"]

                elif field == "clientAuth":
                    self._user_configuration["clientAuth"] = actual_dict["finding"] != "none"
        self._user_configuration["sha2_preference"] = self._check_sha2_preference(supported_sigalgs)
        # import pprint
        # with open("dump.txt", "w") as f:
        #    pprint.pprint(self._user_configuration, stream=f)

    def _is_sha2_sigalg(self, sigalg: str):
        hash_name = None
        if "+" in sigalg:
            hash_name = sigalg.split("+")[-1]
        else:
            hash_name = self._sigalg_hash_mapping.get(sigalg)
        
        return hash_name is not None and hash_name.lower().replace("-", "") in {
            "sha224", "sha256", "sha384", "sha512"
            }

    def _send_sha2_probe(self, non_sha2: str, sha2: str, tls_version: str):
        # the order of the sigalgs sent to the server has to be [non-sha2, sha2]
        sigalgs = [self._sigalg_codepoint(convert_signature_algorithm(non_sha2)),
                   self._sigalg_codepoint(convert_signature_algorithm(sha2))]
        if None in sigalgs:
            # print(sigalgs)
            self._logging.warning(f"SHA-2 preference probe failed for TLS 1.{tls_version}: unknown signature algorithm in {non_sha2}, {sha2}")
            return None
        host, _, port = self.hostname_and_port.rpartition(":")
        settings = HandshakeSettings()
        if tls_version == "2":
            settings.minVersion = settings.maxVersion = (3, 3)

        class ProbeConnection(TLSConnection):
            # sends our own ClientHello so the offer bypasses the settings validation,
            # the rest of the library handshake then runs unchanged
            def _clientSendClientHello(self, settings, session, srpUsername, *args, **kwargs):
                if tls_version == "2":
                    client_hello = ClientHello()
                    client_hello.create(
                        (3, 3), bytearray(32), bytearray(0),
                        [0xC030, 0xC02F, 0xC028, 0xC027, 0xC014, 0xC013, 0xC02B, 0xC02C],
                        extensions=[
                            SNIExtension().create(bytearray(host, "ascii")),
                            RenegotiationInfoExtension().create(bytearray(0)),
                            ECPointFormatsExtension().create([0]),
                            SessionTicketExtension().create(bytearray(0)),
                            SignatureAlgorithmsExtension().create(sigalgs),
                            SupportedGroupsExtension().create([GroupName.x25519, GroupName.secp256r1]),
                        ]
                    )
                else:
                    key_share = TLSConnection._genKeyShareEntry(GroupName.x25519, (3, 4))
                    client_hello = ClientHello()
                    client_hello.create(
                        (3, 3), bytearray(32), bytearray(0), [0x1301, 0x1302, 0x1303],
                        extensions=[
                            SupportedVersionsExtension().create([(3, 4)]),
                            SignatureAlgorithmsExtension().create(sigalgs),
                            SupportedGroupsExtension().create([GroupName.x25519]),
                            ClientKeyShareExtension().create([key_share]),
                        ]
                    )
                for result in self._sendMsg(client_hello):
                    yield result
                yield client_hello

        with socket.create_connection((host, int(port)), timeout=30) as sock:
            conn = ProbeConnection(sock)
            try:
                conn.handshakeClientCert(settings=settings)
            except Exception as e:
                self._logging.debug(f"handshake stopped for TLS 1.{tls_version}: {e}")
            scheme = conn.serverSigAlg
        if scheme is None:
            self._logging.warning(f"SHA-2 preference probe failed for TLS 1.{tls_version}: server did not send a signature scheme")
            return None
        return self._is_sha2_scheme(scheme)

    @staticmethod
    def _sigalg_codepoint(name: str):
        for key, value in load_configuration("sigalgs_table", "configs/compliance/").items():
            # print(name)
            if name in (value.get("iana"), value.get("ietf")):
                # https://stackoverflow.com/questions/7787423/c-get-nth-byte-of-integer, thanks
                # print(name)
                code = int(key, 16)
                return (code >> 8, code & 0xFF)
        return None

    @staticmethod
    def _is_sha2_scheme(scheme: tuple) -> bool:
        code = (scheme[0] << 8) | scheme[1]
        entry = load_configuration("sigalgs_table", "configs/compliance/").get(f"0x{code:04x}", {})
        name = (entry.get("ietf") or entry.get("iana") or "").lower()
        return any(h in name for h in (
            "sha224", "sha256", "sha384", "sha512"
            ))

    def _check_sha2_preference(self, supported_sigalgs: list):
        unique_sigalgs = set(supported_sigalgs)
        sha2_sigalgs = [s for s in unique_sigalgs if self._is_sha2_sigalg(s)]
        self._logging.debug(f"got sha2 sigalgs: {sha2_sigalgs}")
        non_sha2_sigalgs = [s for s in unique_sigalgs if not self._is_sha2_sigalg(s)]
        self._logging.debug(f"got non sha2 sigalgs: {non_sha2_sigalgs}")
        if not sha2_sigalgs or not non_sha2_sigalgs:
            return True
        non_sha2 = non_sha2_sigalgs[0]
        # send a "same family" sha2 signature algorithm if possible
        sha2 = next(
            (s for s in sha2_sigalgs if s.split("+")[0] == non_sha2.split("+")[0]),
            sha2_sigalgs[0]
        )
        for tls_version in ("2","3"):
            result = self._send_sha2_probe(non_sha2, sha2, tls_version)
            if result is not None:
                return result
        return True

    def update_result(self, sheet, name, entry_level, enabled, source, valid_condition, hostname):
        information_level = None
        action = None
        entry_level = get_standardized_level(
            entry_level) if entry_level else None
        total_string_only = False
        if entry_level == "must" and valid_condition and not enabled:
            information_level = "MUST"
            action = "has to be enabled"
        elif ((entry_level in ["must", "recommended"] or
               (entry_level == "optional" and source in self.enable_optional_guideline))
                and enabled and valid_condition and sheet in self.report_config.get("has_total_string", [])):
            # these entries are not added to the output dict
            total_string_only = True
            information_level = "MUST"
            action = "has to be enabled"
        elif entry_level == "must not" and valid_condition and enabled:
            information_level = "MUST NOT"
            action = "has to be disabled"
        elif entry_level == "recommended" and valid_condition and not enabled:
            information_level = "RECOMMENDED"
            action = "should be enabled"
        elif (entry_level in ["must", "recommended"] and enabled and not valid_condition and
              sheet in self.report_config.get("has_specific_textual", [])):
            information_level = entry_level.upper()
            # The action does not matter in this case
            action = "should be enabled" if information_level == "RECOMMENDED" else "has to be enabled"
        elif entry_level == "not recommended" and valid_condition and enabled:
            information_level = "NOT RECOMMENDED"
            action = "should be disabled"
        elif entry_level == "optional" and valid_condition and not enabled and source in self.enable_optional_guideline:
            information_level = "OPTIONAL"
            action = "can be enabled"
        # case of entries that are enabled but the condition is not valid
        elif entry_level in ["must", "recommended", "optional"] and enabled and not valid_condition:
            information_level = self.level_flipper.get(
                entry_level, entry_level.upper()).upper()
            action = ""
            if information_level == "MUST NOT":
                action += "has to be disabled"
            elif information_level == "NOT RECOMMENDED":
                action += "should be disabled"
            action += " because the condition is not valid, "
        if not self._output_dict.get(sheet):
            self._output_dict[sheet] = {
                "entries_add": [],
                "entries_remove": [],
                "notes": []
            }
        else:
            if not self._output_dict[sheet].get("notes"):
                self._output_dict[sheet]["notes"] = []
            if not self._output_dict[sheet].get("entries_add"):
                self._output_dict[sheet]["entries_add"] = []
            if not self._output_dict[sheet].get("entries_remove"):
                self._output_dict[sheet]["entries_remove"] = []
        compliant = (information_level in ["MUST", "RECOMMENDED", "OPTIONAL"] and enabled and valid_condition) \
            or (information_level in ["MUST NOT", "NOT RECOMMENDED"] and not enabled)
        if not compliant and information_level is None:
            compliant = (entry_level in ["must", "recommended", "optional"] and enabled and valid_condition) or (
                entry_level in ["must not", "not recommended"] and not enabled and valid_condition) or \
                entry_level == "<Not mentioned>" or entry_level is None
        elif not compliant and information_level == "INFO":
            compliant = True

        if information_level:
            if entry_level in ["must", "recommended", "optional"]:
                self._output_dict[sheet]["entries_add"].append(name)
            elif entry_level in ["must not", "not recommended"]:
                self._output_dict[sheet]["entries_remove"].append(name)
            self._output_dict[sheet][name] = {
                "level": information_level,
                "action": action,
                "source": source,
                "total_string_only": total_string_only,
                "original_level": entry_level,
                "enabled": enabled,
                "compliant": compliant
            }
        elif name not in self._output_dict[sheet]:
            self._output_dict[sheet][name] = {
                "level": "INFO",
                "action": "NOTE: ",
                "source": source,
                "original_level": entry_level,
                "enabled": enabled,
                "compliant": compliant
            }
            self._output_dict[sheet]["notes"].append(name)
        if not self._output_dict[sheet].get("guidelines"):
            self._output_dict[sheet]["guidelines"] = set()
        self._output_dict[sheet]["guidelines"].add(source)

    def add_conditional_notes(self, enabled, valid_condition):
        conditional_notes = "\nNOTE: "
        for entry in self._condition_parser.entry_updates.keys():
            if entry.startswith("note_"):
                notes = self._condition_parser.entry_updates.get(entry)
                note_type = entry.split("_")[1]
                if note_type == "enabled" and enabled:
                    conditional_notes += "\n".join(notes)
                elif note_type == "disabled" and not enabled:
                    conditional_notes += "\n".join(notes)
                elif note_type == "true" and valid_condition:
                    conditional_notes += "\n".join(notes)
                elif note_type == "false" and not valid_condition:
                    conditional_notes += "\n".join(notes)
        if len(conditional_notes) == 7:
            conditional_notes = ""
        return conditional_notes

    def _retrieve_entries(self, sheets_to_check, columns, additional_filters=None, tables_copy=None):
        """
        Given the input dictionary and the list of columns updates the entries field with a dictionary in the form
        sheet: data. The data is ordered by name
        """
        self._logging.debug("Retrieving entries from database")
        entries = {}
        tables = []
        for sheet in sheets_to_check:
            columns_to_get = []
            columns_to_use = self.sheet_columns.get(
                sheet, {"columns": columns})["columns"]
            if sheet in has_numeric_id:
                # if the sheet has a numeric id then I need to add it to the columns
                columns_to_use = ["id"] + columns_to_use
            if not self._output_dict.get(sheet):
                self._output_dict[sheet] = {}
            for guideline in sheets_to_check[sheet]:
                if guideline.upper() in self._guidelines:
                    table_name = self._database_instance.get_table_name(sheet, guideline,
                                                                        sheets_to_check[sheet][guideline])
                    tables.append(table_name)
            for t in tables:
                for column in columns_to_use:
                    # all the columns are repeated to make easier index access later
                    columns_to_get.append(f"{t}.{column}")
            query_filter = self.get_filters(sheet)
            if additional_filters and additional_filters.get(sheet):
                additional_filter = additional_filters[sheet]
                if query_filter:
                    # Remove "WHERE" from the string
                    additional_filter = additional_filter.replace(
                        "WHERE", " AND ")
                if "level" in additional_filter and tables:
                    strip_first = 2 if query_filter else 1
                    parts = additional_filter.split(" ")
                    filter_base = " ".join(parts[:strip_first])
                    repeat_filter = " ".join(parts[strip_first:])
                    repeat_filter = [f"({repeat_filter})"] * len(tables)
                    repeat_filter = " OR ".join(repeat_filter)
                    for table in tables:
                        # First level is substituted with the table_name.lvl then it is brought back as level
                        # this is needed to avoid replacing the same "level" occurrence many times
                        repeat_filter = repeat_filter.replace(
                            "level", table + ".lvl", 1)
                    repeat_filter = repeat_filter.replace("lvl", "level")
                    additional_filter = filter_base + repeat_filter
                query_filter += additional_filter
            if tables:
                query_filter = query_filter.replace(
                    "name", tables[0] + ".name")

            join_condition = "ON {first_table}.id == {table}.id".format(
                first_table=tables[0], table="{table}")
            data = self._database_instance.run(join_condition=join_condition, columns=columns_to_get, tables=tables,
                                               other_filter=query_filter)
            entries[sheet] = data
            if tables_copy is not None:
                tables_copy[sheet] = tables
            tables = []
        return entries

    def _evaluate_one_entry(self, entry, sheet, name_columns, level_index, name_index, condition_index, hostname):
        name = entry[name_index]
        level = entry[level_index]
        condition = entry[condition_index]
        enabled = self._condition_parser.is_enabled(self._user_configuration, sheet, name,
                                                    entry, condition=condition,
                                                    certificate_index=self._certificate_index)
        valid_condition = True
        notes = [""]
        if condition:
            valid_condition = self._condition_parser.run(
                condition, enabled, cert_index=self._certificate_index)
            enabled = self._condition_parser.entry_updates.get(
                "is_enabled", enabled)
            enabled, valid_condition, level, priority = self.handle_conditions_results(
                notes, enabled, valid_condition, level, condition, name)

        self._condition_parser.entry_updates = {}
        note = notes[-1]
        # if has_alternative or additional_notes:
        #     # This is to trigger the output condition. This works because I'm assuming that "THIS" is only
        #     # used in a positive (recommended, must) context.
        #     valid_condition = True
        # if it has multiple name_columns they get only shown in the output
        name = "_".join([str(entry[i]) for i in name_columns])
        # Filter for TLS1.3 ciphers
        if name in self.tls1_3_ciphers:
            sheet = "CipherSuitesTLS1.3"

        if sheet == "Extension" and not self._condition_parser.check_extension_availability(
                name, self._user_configuration):
            level = "<Not mentioned>"
        self.update_result(sheet, name, level, enabled,
                           entry[-1], valid_condition, hostname)

        if note and self._output_dict[sheet].get(name) is not None:
            self._output_dict[sheet][name]["notes"] = note
        if sheet == "KeyLengths" and enabled and valid_condition and level in ["recommended", "must"] and "DH" not in name:
            self.valid_keysize = True
        if level == "not recommended":
            self._output_dict[sheet]["not_recommended_count"] = self._output_dict[sheet].get(
                "not_recommended_count", 0) + 1

    def handle_conditions_results(self, notes, enabled, valid_condition, level, condition, name):
        if self._condition_parser.entry_updates.get("disable_if"):
            enabled = self.check_disable_if(self._condition_parser.entry_updates.get("disable_if"),
                                            enabled, valid_condition)
        if self._condition_parser.entry_updates.get("flip_level"):
            level = self.level_flipper.get(level, level)
        if self._condition_parser.entry_updates.get("levels"):
            potential_levels = self._condition_parser.entry_updates.get(
                "levels")
            level = potential_levels[self.level_to_use(
                potential_levels, self._security)]
        new_level = self._condition_parser.entry_updates.get(
            "force_level", level)
        if new_level:
            level = new_level
        has_alternative = self._condition_parser.entry_updates.get(
            "has_alternative")
        additional_notes = self._condition_parser.entry_updates.get(
            "notes", "")
        conditional_notes = self.add_conditional_notes(
            enabled, valid_condition)
        notes[-1] += conditional_notes
        if has_alternative and not enabled and isinstance(condition, str) and condition.count(" ") > 1:
            parts = condition.split(" ")
            # Tokens[1] is the logical operator
            notes[-1] += f"\nNOTE: {name} {parts[1].upper()} {' '.join(parts[2:])} is needed"
            # This is to trigger the output condition. This works because I'm assuming that "THIS"
            # is only used in a positive (recommended, must) context.
            valid_condition = True
        if additional_notes:
            notes[-1] += "\nNOTE: "
            notes[-1] += "\n".join(additional_notes)
        priority = self._condition_parser.entry_updates.get(
            "priority", -1 if level == "optional" else 0)
        return enabled, valid_condition, level, priority

    def _evaluate_entries(self, sheets_to_check, original_columns, entries_to_check):
        """
        This function checks the entries with the same name and chooses which guideline to follow for that entry.
        The results can be found in the evaluated_entries field. The dictionary will have form:
        self.evaluated_entries[sheet][count] = {
                        "name": str, The name of the entry
                        "level": str, The level that resulted from the evaluation
                        "source": str, The guideline from which the level is deducted
                        "enabled": bool, If the entry is enabled in the configuration,
                        "valid_condition": bool, If the condition is valid or not
                        "note": str, Eventual note
                    }
        :param sheets_to_check: The input dictionary
        :param columns: columns used to retrieve data from database
        :type columns: list
        """
        # The entry is composed of all the columns repeated n times, with n being the number of guidelines.
        # The step is the number of columns. This allows easy data retrieval by doing something like:
        # "value_index * step * guideline_index" to retrieve data for a specific guideline
        evaluated_entries = {}
        for sheet in entries_to_check:
            columns = self.sheet_columns.get(
                sheet, {"columns": original_columns})["columns"]
            if sheet in has_numeric_id:
                # if the sheet has a numeric id then I need to add it to the columns
                columns = ["id"] + columns
            guideline_index = columns.index("guidelineName")
            # A more fitting name could be current_requirement_level
            level_index = columns.index("level")
            name_index = columns.index("name")
            condition_index = columns.index("condition")
            # this variable is needed to get the relative position of the condition in respect of the level
            level_to_condition_index = condition_index - level_index
            # this variable is needed to get the relative position of the guideline in respect of the level
            level_to_guideline_index = guideline_index - level_index
            step = len(columns)
            entries = entries_to_check[sheet]
            if not evaluated_entries.get(sheet):
                evaluated_entries[sheet] = {}
            custom_guidelines_list = sheets_to_check[sheet].keys(
            ) - self._guidelines
            total = 0
            names = []
            for entry in entries:
                # These three are lists and not a single dictionary because the function level_to_use takes a list
                conditions = []
                levels = []
                # list holding all the notes so that a note gets displayed only if needed
                notes = []
                priorities = []
                name = entry[name_index]
                names.append(name)

                pos = level_index
                field_is_enabled_in_guideline = {}
                while pos < len(entry):
                    level = entry[pos]
                    priority = -1 if level == "optional" else 0
                    condition = entry[pos + level_to_condition_index]
                    guideline = entry[pos + level_to_guideline_index]

                    valid_condition = True
                    # Add an empty string to the notes so that all the notes are in the same position of their entry
                    notes.append("")
                    if isinstance(self, Generator):
                        enabled = level in ["MUST", "RECOMMENDED"]
                    else:
                        enabled = ConditionParser.is_enabled(self._user_configuration, sheet, name, entry,
                                                             certificate_index=self._certificate_index)
                    if condition:
                        tokens = re.split(self._condition_parser.splitting_capturing_regex, condition,
                                          flags=re.IGNORECASE)
                        tokens = [token for token in tokens if token]
                        # If a condition of type "this or" goes through it checks the user_configuration status which at
                        # this point is not filled yet
                        if isinstance(self, Generator):
                            while "THIS" in tokens:
                                i = tokens.index("THIS")
                                tokens.insert(i, "True")
                                i += 1
                                removing = 2
                                while i < len(tokens) and removing:
                                    if tokens[i] in [" and ", " or "]:
                                        removing -= 1
                                    if removing:
                                        tokens.pop(i)
                            condition = " ".join(tokens)
                            if sheet in ["Certificate", "CertificateExtensions"]:
                                condition = ""

                        valid_condition = self._condition_parser.run(condition, enabled,
                                                                     cert_index=self._certificate_index)
                        enabled = self._condition_parser.entry_updates.get(
                            "is_enabled", enabled)
                        self._logging.debug(
                            f"Condition: {condition} - enabled: {enabled} - valid: {valid_condition}")
                        enabled, valid_condition, level, priority = self.handle_conditions_results(
                            notes, enabled, valid_condition, level, condition, name)

                    conditions.append(valid_condition)
                    levels.append(level)
                    priorities.append(priority)
                    field_is_enabled_in_guideline[guideline] = enabled
                    pos += step
                best_level = self.level_to_use(levels, self._security)
                resulting_level = levels[best_level]
                priority = priorities[best_level]
                condition = conditions[best_level]
                note = notes[best_level]
                # if best level is 0 it is the first one
                source_guideline = entry[guideline_index + step * best_level]
                for guideline in custom_guidelines_list:
                    custom_entry = self._custom_guidelines[guideline].get(
                        sheet, {}).get(name)
                    if custom_entry:
                        condition = custom_entry.get("condition", "")
                        levels = [resulting_level, custom_entry["level"]]
                        guidelines_to_check = list(sheets_to_check[sheet])
                        # If the custom_guideline appears before the source_guideline (actual guideline from which
                        # the level was deducted) it has greater priority, so it is necessary to switch them
                        if guidelines_to_check.index(guideline) < guidelines_to_check.index(source_guideline.upper()):
                            levels = levels[::-1]
                        best_level = self.level_to_use(levels, self._security)
                        # if best_level is 0 the source_guideline is the best
                        if best_level:
                            source_guideline = guideline
                        resulting_level = levels[best_level]
                        enabled = ConditionParser.is_enabled(self._user_configuration, sheet, name, entry,
                                                             certificate_index=self._certificate_index)
                        if condition.strip():
                            valid_condition = self._condition_parser.run(
                                condition, enabled, cert_index=self._certificate_index)
                            enabled, valid_condition, resulting_level, priority = self.handle_conditions_results(
                                notes, enabled, valid_condition, resulting_level, condition, name)
                        field_is_enabled_in_guideline[guideline] = enabled

                if sheet == "Extension" and not self._condition_parser.check_extension_availability(
                        name, self._user_configuration):
                    resulting_level = "<Not mentioned>"

                # Save it to the dictionary
                evaluated_entries[sheet][total] = {
                    "entry": entry,
                    "level": resulting_level,
                    "source": source_guideline,
                    "enabled": field_is_enabled_in_guideline[source_guideline],
                    "valid_condition": condition,
                    "note": note,
                    "priority": priority
                }
                if level == "not recommended":
                    self._output_dict[sheet]["not_recommended_count"] = self._output_dict[sheet].get(
                        "not_recommended_count", 0) + 1
                total += 1
            for guideline in self._custom_guidelines:
                custom_entry = self._custom_guidelines[guideline].get(
                    sheet, {})
                missing_names = set(custom_entry.keys()) - set(names)
                for name in missing_names:
                    entry = [None] * len(columns)
                    entry[name_index] = name
                    level = custom_entry[name]["level"]
                    enabled = ConditionParser.is_enabled(self._user_configuration, sheet, name, entry,
                                                         certificate_index=self._certificate_index)
                    condition = custom_entry[name].get("condition", "")
                    valid_condition = True
                    priority = -1 if level == "optional" else 0
                    if condition.strip():
                        valid_condition = self._condition_parser.run(
                            condition, enabled, cert_index=self._certificate_index)
                        enabled, valid_condition, level, priority = self.handle_conditions_results(
                            notes, enabled, valid_condition, level, condition, name)
                    evaluated_entries[sheet][total] = {
                        "entry": entry,
                        "level": level,
                        "source": guideline,
                        "enabled": enabled,
                        "valid_condition": valid_condition,
                        # TODO handle notes here
                        "note": "",
                        "priority": priority
                    }
                    total += 1
        return evaluated_entries

    @staticmethod
    def check_disable_if(condition, enabled, valid_condition):
        if not condition:
            return enabled
        if isinstance(condition, str):
            if condition in ["True", "False"]:
                return (condition == "True") == valid_condition
        return enabled

    def get_cert_key_types(self):
        key_types = []
        for cert in self._user_configuration.get("Certificate", {}):
            # This list is used to check which cipher-suites are offered, intermediate certificates aren't necessary
            if not cert.startswith("int"):
                sigalg = self._user_configuration["Certificate"][cert].get(
                    "KeyAlg")
                if sigalg:
                    key_types.append(sigalg)
        return key_types


class Generator(Compliance):
    """This class only exists to add fields that are needed by the generator to the Compliance class"""

    def __init__(self):
        super().__init__()
        self._configuration_rules = load_configuration(
            "configuration_rules", "configs/compliance/generate/")
        self._configuration_mapping = load_configuration(
            "configuration_mapping", "configs/compliance/generate/")
        self._ciphers1_2_filter = "WHERE name NOT IN (\"" + "\" , \"".join(
            self.tls1_3_ciphers) + "\")"
        self._ciphers1_3_filter = "WHERE name IN (\"" + \
            "\" , \"".join(self.tls1_3_ciphers) + "\")"
        self._reverse_mapping = dict(
            [(v, k) for k, v in sheets_mapping.items()])
        self.has_tls12 = None

    def _get_config_name(self, field):
        name = self._configuration_mapping.get(field, None)
        if isinstance(name, dict):
            name = list(name.keys())[0]
        return name

    def _fill_user_configuration(self):
        assert self._config_class is not None
        # reset user_configuration to avoid issues
        self._user_configuration = {}
        output_dict = self._config_class.output_dict
        for field in output_dict:
            config_field = self._get_config_name(field)
            save_in = self._user_configuration_types.get(config_field)
            save_in = self._type_converter.get(save_in)
            current_field = output_dict[field]
            if config_field and save_in:
                if self._user_configuration.get(config_field) is None:
                    self._user_configuration[config_field] = save_in()
                user_conf_field = self._user_configuration[config_field]
                if isinstance(user_conf_field, list):
                    values = [
                        val for val in current_field if current_field[val]["added"]]
                    user_conf_field.extend(values)
                elif isinstance(user_conf_field, set):
                    values = [
                        val for val in current_field if current_field[val]["added"]]
                    user_conf_field.update(values)
                elif isinstance(user_conf_field, dict):
                    for val in current_field:
                        if config_field == "Protocol":
                            new_val = val.replace("v", " ")
                            if len(new_val) < 6:
                                new_val += ".0"
                            user_conf_field[new_val] = current_field[val]["added"]
                        elif config_field == "Extension":
                            self._database_instance.input(
                                ["Extension"], other_filter=f'WHERE name=="{val}"')
                            iana_code = self._database_instance.output(["iana_code"])[
                                0][0]
                            user_conf_field[str(iana_code)] = val

    # To override
    def _worker(self, sheets_to_check, hostname):
        """
        :param sheets_to_check: dict of sheets that should be checked in the form: sheet:{protocol, version_of_protocol}
        :type sheets_to_check: dict

        :return: processed results
        :rtype: dict

        :raise  NotImplementedError:
        """
        raise NotImplementedError("This method should be reimplemented")

    def _check_conditions(self):
        """
        Checks the conditions and removes/adds fields if needed
        """
        conditions_to_check = self._config_class.conditions_to_check
        for index in conditions_to_check:
            expression = conditions_to_check[index]["expression"]
            level = get_standardized_level(conditions_to_check[index]["level"])
            data = conditions_to_check[index]["data"]
            columns = conditions_to_check[index]["columns"]
            guideline = conditions_to_check[index]["guideline"]
            field = conditions_to_check[index]["field"]
            enabled = level in ["recommended", "must"]
            name = conditions_to_check[index]["name"]
            valid_condition = self._condition_parser.run(
                expression, enabled, cert_index=self._certificate_index)
            field_rules = self._configuration_rules.get(field, {})
            if self._condition_parser.entry_updates.get("levels"):
                potential_levels = self._condition_parser.entry_updates.get(
                    "levels")
                level = potential_levels[self.level_to_use(
                    potential_levels, self._security)]
            if self._condition_parser.entry_updates.get("force_level"):
                level = self._condition_parser.entry_updates["force_level"]
            if not valid_condition and enabled:
                self._config_class.remove_field(field, name)
            elif level in ["not recommended", "must not"] and valid_condition:
                self._config_class.remove_field(field, name)
            elif enabled and valid_condition:
                self._config_class.add_configuration_for_field(
                    field, field_rules, data, columns, guideline)

    def output(self):
        self._fill_user_configuration()
        self._condition_parser = ConditionParser(self._user_configuration)
        self._check_conditions()
        self._output_dict = self._config_class.configuration_output()
        self._output_dict = pruner(self._output_dict)
        self._prepare_generate_output()
        with open("tmp_output_dict.json", "w") as f:
            json.dump(self._output_dict, f, indent=4)
        return self._output_dict.copy()

    def _sheet_to_name(self, sheet):
        sheet_name = self._configuration_mapping.get(sheet, None)
        if isinstance(sheet_name, dict):
            for sheet_name, value in sheet_name.items():
                if "ciphers1_3" in value:
                    sheet_name = sheet_name + "TLS1.3"
        return sheet_name

    def _prepare_generate_output(self):
        new_dict = {}
        configuration = self._output_dict["configuration"].lower()
        if configuration == "apache":
            configuration = "Apache"
        for sheet in self._output_dict:
            if not sheet or not sheet[0].isupper():
                continue
            # compact sheets with the same name
            sheet_name = self._sheet_to_name(sheet)
            if sheet_name is None:
                continue
            if not new_dict.get(sheet_name):
                new_dict[sheet_name] = {}
            new_dict[sheet_name].update(self._output_dict[sheet])
        # move the post_actions_output to the respective sheet
        for sheet in self._output_dict.get("post_actions_output", {}):
            for entry, values in self._output_dict["post_actions_output"][sheet].items():
                for value, content in values.items():
                    if new_dict.get(sheet) is None:
                        new_dict[sheet] = {}
                    if new_dict[sheet].get(value):
                        new_dict[sheet][value]["status"] = content
                    else:
                        new_dict[sheet][value] = content

        self._output_dict = new_dict
        sheets_to_remove = []
        for sheet in self._output_dict:
            if not sheet[0].isupper():
                continue

            if self._output_dict[sheet].get("user_action") and len(self._output_dict[sheet]) == 1:
                self._output_dict[sheet]["placeholder"] = True
                continue

            to_append = {
                "Apache": "",
                "nginx": ""
            }
            guidelines = []
            self._output_dict[sheet]["entries_add"] = []
            self._output_dict[sheet]["entries_remove"] = []
            self._output_dict[sheet]["notes"] = []
            valid_count = 0
            for k, el in self._output_dict[sheet].items():
                if isinstance(el, dict):
                    guideline = el.get("source")
                    if guideline:
                        guidelines.append(guideline)
                    if el.get("added"):
                        self._output_dict[sheet]["entries_add"].append(k)
                    if el.get("level", "<Not mentioned>") != "<Not mentioned>":
                        valid_count += 1
            if not valid_count:
                sheets_to_remove.append(sheet)
            guidelines = ", ".join(list(dict.fromkeys(guidelines)))
            mitigation = MitigationLoader().load_mitigation("Generate_" + sheet)
            mitigation["Entry"]["Description"] = mitigation["Entry"]["Description"].format(sheet=sheet,
                                                                                           guidelines=guidelines)
            textual = mitigation["Entry"]["Mitigation"]["Textual"]
            conf_instructions = mitigation.get("#ConfigurationInstructions")
            total_string_apache = total_string_nginx = "<code>"
            if self._output_dict[sheet]["entries_add"]:
                add_string = "<br/>- {name} {action} according to {source}"
                add_list = []
                total_string_apache, total_string_nginx = self.format_output_string(add_string, sheet,
                                                                                    conf_instructions,
                                                                                    total_string_apache,
                                                                                    total_string_nginx,
                                                                                    "entries_add",
                                                                                    add_list,
                                                                                    to_append)
                # this is necessary to avoid having an extra empty line
                textual = textual.format(add="".join(
                    add_list), remove="{remove}", notes="{notes}")
            else:
                # remove the line that contains {add}
                lines = textual.split("<br/>")
                textual = "<br/>".join(
                    [line for line in lines if "{add}" not in line])
            # if self._output_dict[sheet].get("only_total_string_add"):
            #     # remove the first line from Textual
            #     textual = "<br/>".join(lines[1:])
            if self._output_dict[sheet]["entries_remove"]:
                remove_string = "<br/>- {name} {action} according to {source}"
                remove_list = []
                total_string_apache, total_string_nginx = self.format_output_string(remove_string, sheet,
                                                                                    conf_instructions,
                                                                                    total_string_apache,
                                                                                    total_string_nginx,
                                                                                    "entries_remove",
                                                                                    remove_list,
                                                                                    to_append)
                textual = textual.replace(
                    "{add}<br/>{remove}", "{add}{remove}")
                textual = textual.format(
                    remove="".join(remove_list), notes="{notes}")
            else:
                # remove the line that contains {remove}
                lines = textual.split("<br/>")
                textual = "<br/>".join(
                    [line for line in lines if "{remove}" not in line])
            if self._output_dict[sheet]["notes"]:
                notes_string = "<br/>{name}"
                notes_list = []
                total_string_apache, total_string_nginx = self.format_output_string(notes_string, sheet,
                                                                                    conf_instructions,
                                                                                    total_string_apache,
                                                                                    total_string_nginx,
                                                                                    "notes",
                                                                                    notes_list,
                                                                                    to_append)
                textual = textual.format(notes="".join(notes_list))
            else:
                # remove the line that contains {notes}
                lines = textual.split("<br/>")
                textual = "<br/>".join(
                    [line for line in lines if "{notes}" not in line])
            mitigation["Entry"]["Mitigation"]["Textual"] = textual
            if conf_instructions.get("openssl_dependency"):
                mitigation = self._handle_openssl_dependency(
                    conf_instructions, mitigation)
            if configuration == "nginx" and total_string_nginx != "<code>":
                if conf_instructions["mode"].startswith("standard"):
                    total_string_nginx += ";</code>"
                else:
                    total_string_nginx = total_string_nginx.replace(
                        "<code>", "", 1)
                    if total_string_nginx.startswith("<br/>"):
                        total_string_nginx = total_string_nginx[5:]
                mitigation["Entry"]["Mitigation"]["nginx"] = mitigation["Entry"]["Mitigation"]["nginx"].format(
                    total_string=total_string_nginx)
            if configuration == "Apache" and total_string_apache != "<code>":
                if conf_instructions["mode"].startswith("standard"):
                    total_string_apache += ";</code>"
                else:
                    total_string_apache = total_string_apache.replace(
                        "<code>", "", 1)
                    if total_string_apache.startswith("<br/>"):
                        total_string_apache = total_string_apache[5:]
                mitigation["Entry"]["Mitigation"]["Apache"] = mitigation["Entry"]["Mitigation"]["Apache"].format(
                    total_string=total_string_apache)
            mitigation["Entry"]["Mitigation"][configuration] += to_append.get(
                configuration, "")
            if not len(self._output_dict[sheet]["entries_add"]) and \
                not len(self._output_dict[sheet]["entries_remove"]) and \
                    mitigation["Entry"]["Mitigation"]["Textual"].count("<br/>") > 1:
                mitigation["Entry"]["Mitigation"]["Textual"] = "<br/>".join(
                    mitigation["Entry"]["Mitigation"]["Textual"].split("<br/>")[1:])
            self.remove_duplicates_from_mitigation(mitigation, "<br/>")

            missing_elements = []
            for el in self._output_dict[sheet]:
                if isinstance(self._output_dict[sheet][el], dict):
                    if self._output_dict[sheet][el].get("status"):
                        missing_elements.append(el)
            if not missing_elements:
                mitigation["Entry"]["Mitigation"].pop("Missing", None)
            else:
                format_string = "<br/>- {name} can NOT be added with level {level} according to {source}"
                total_dict = {}
                statuses_mapping = {}
                for el in missing_elements:
                    tmp_el_dict = self._output_dict[sheet][el]
                    tmp_el_dict["level"] = tmp_el_dict["level"].upper()
                    new_status = statuses_mapping.get(
                        tmp_el_dict["status"], None)
                    if new_status is None:
                        new_status = "(" + \
                            chr(len(statuses_mapping.keys())+97) + ")"
                        statuses_mapping[tmp_el_dict["status"]] = new_status
                    tmp_el_dict["status"] = new_status
                    total_dict[el] = tmp_el_dict
                    lines = mitigation["Entry"]["Mitigation"]["Textual"].split(
                        "<br/>")
                    mitigation["Entry"]["Mitigation"]["Textual"] = "<br/>".join(
                        [line for line in lines if el not in line])

                reverse_statuses_mapping = {
                    v: k for k, v in statuses_mapping.items()}
                total_dict["mapping"] = reverse_statuses_mapping
                mitigation["Entry"]["Mitigation"]["Missing"] = total_dict
            for conf in to_append:
                if conf != configuration:
                    mitigation["Entry"]["Mitigation"].pop(conf, None)
            self._output_dict[sheet]["mitigation"] = mitigation

        for sheet in sheets_to_remove:
            self._output_dict.pop(sheet)
        self._output_dict["additional_info"] = {
            "name": configuration,
            "openssl_version": self._openssl_version,
            "placeholder": True
        }

    def get_sheet_filter(self, sheet):
        # Dictionaries are used for specific things like a directive that enables an extension for this reason it is
        # used a filter on the query to get that specific thing by name
        if isinstance(sheet, dict):
            table_to_search = list(sheet.keys())[0]
            name_to_search = sheet[table_to_search]
            if name_to_search[0] == "{" and name_to_search[-1] == "}":
                name_to_search = name_to_search[1:-1]
                name_to_search = self.__getattribute__(name_to_search)
            query_filter = name_to_search
            sheet = table_to_search
        else:
            query_filter = ""
        return sheet, query_filter


class AliasParser:
    def __init__(self):
        self.__logging = Logger("Compliance module")
        self._database_instance = Database()
        self._guidelines = [name[0].upper()
                            for name in self._database_instance.run(["Guideline"])]
        # simple regex to find and capture all occurrences of the guidelines
        self._splitting_regex = "(" + ")|(".join(self._guidelines) + ")"
        self._sheets_versions_dict = {}
        self._fill_sheets_dict()
        self._guidelines_versions = {}
        self._fill_guidelines_versions()
        self._aliases = load_configuration(
            "alias_mapping", "configs/compliance/alias/")
        self._default_versions = load_configuration(
            "default_versions", "dependencies/tls-compliance-dataset/utils/")

    def list_aliases(self):
        print("Alias mapping:")
        for el in self._aliases:
            print(el, ":", self._aliases[el])
        import sys
        sys.exit(0)

    def list_strings(self):
        print("Valid strings:")
        for guideline in self._guidelines_versions:
            sets = [self._guidelines_versions[guideline][k]
                    for k in self._guidelines_versions[guideline]]
            # this first list comprehension is needed to later check if there are any versions.
            combinations = [
                combination for combination in itertools.product(*sets)]
            if combinations and combinations[0]:
                print("Strings for guideline: ", guideline)
                # First I join the output from itertools.product using "-" then I prepend guideline_ to it and in the
                # end I join all the versions using ","
                result = ",".join([guideline + "-" + "-".join(combination)
                                  for combination in combinations])
                print(result)
            else:
                print("Guideline ", guideline,
                      " doesn't have any special version")
            print("")
        print("NOTE: if a version is omitted the default one will be used.")
        import sys
        sys.exit(0)

    def _fill_sheets_dict(self):
        for table in self._database_instance.table_names:
            tokens = re.split(self._splitting_regex,
                              table, flags=re.IGNORECASE)
            tokens = [t for t in tokens if t]
            # If the length is one or less the table is a general data table.
            if len(tokens) > 1:
                sheet = tokens[0]
                guideline = tokens[1]
                version = tokens[2] if len(tokens) == 3 else ""
                if self._sheets_versions_dict.get(sheet) is None:
                    self._sheets_versions_dict[sheet] = {guideline: set()}
                if self._sheets_versions_dict[sheet].get(guideline) is None:
                    self._sheets_versions_dict[sheet][guideline] = set()
                self._sheets_versions_dict[sheet][guideline].add(version)

    def _fill_guidelines_versions(self):
        for i, sheet in enumerate(self._sheets_versions_dict):
            for guideline in self._sheets_versions_dict[sheet]:
                if self._guidelines_versions.get(guideline) is None:
                    self._guidelines_versions[guideline] = {}
                guideline_dict = self._guidelines_versions[guideline]
                for version in self._sheets_versions_dict[sheet][guideline]:
                    new_set = True
                    for index in guideline_dict:
                        if version.upper() in guideline_dict[index]:
                            new_set = False
                    if new_set and version:
                        if guideline_dict.get(i) is None:
                            guideline_dict[i] = set()
                        guideline_dict[i].add(version.upper())

    def is_valid(self, alias, custom_guidelines_list):
        if "-" not in alias and alias.upper() not in self._guidelines and alias.upper() not in custom_guidelines_list:
            raise ValueError(f"Alias {alias} not valid")
        tokens = alias.split("-")
        guideline = tokens[0].upper()
        if guideline not in self._guidelines_versions and guideline not in custom_guidelines_list:
            raise ValueError(f"Invalid guideline in alias: {alias}")
        used_sets = set()
        for token in tokens[1:]:
            found = False
            for index in self._guidelines_versions[guideline]:
                # If it is an abbreviation get the complete name.
                token = self._aliases.get(token.upper(), token.upper())
                if token in self._guidelines_versions[guideline][index] and index not in used_sets:
                    found = True
                    used_sets.add(index)
            if not found:
                raise ValueError(f"Invalid version {token} for alias: {alias}")

    def get_sheets_to_check(self, aliases, custom_guidelines):
        sheets_to_check = {}
        for alias in aliases:
            alias = alias.strip()
            if alias == "list":
                # print the list. The function terminates the program
                self.list_strings()
            if alias == "aliases":
                self.list_aliases()
            custom_guidelines_list = set()
            for guideline in custom_guidelines:
                for sheet in custom_guidelines[guideline]:
                    custom_guidelines_list.add(guideline.upper())
            self.is_valid(alias, custom_guidelines_list)
            tokens = alias.split("-")
            guideline_orig = tokens[0]
            guideline = tokens[0].upper()
            tokens.append("")
            for i, sheet in enumerate(self._sheets_versions_dict):
                if sheets_to_check.get(sheet) is None:
                    sheets_to_check[sheet] = {}
                if sheets_to_check[sheet].get(guideline) is None:
                    version = self._default_versions[sheet].get(guideline)
                    if version is not None:
                        sheets_to_check[sheet][guideline] = version
                    elif guideline_orig in custom_guidelines and sheet in custom_guidelines[guideline_orig]:
                        sheets_to_check[sheet][guideline_orig] = ""
                    else:
                        self.__logging.info(
                            f"Skipping {guideline} in {sheet} because no version is available.")
                for token in tokens[1:]:
                    token = token.upper()
                    # If it is an abbreviation get the complete name.
                    token = self._aliases.get(token, token)
                    if sheet + guideline + token in self._database_instance.table_names and \
                            not (token == "" and sheets_to_check[sheet].get(guideline)):
                        sheets_to_check[sheet][guideline] = token

        to_remove = set()
        for sheet in sheets_to_check.keys():
            if not sheets_to_check[sheet].keys():
                to_remove.add(sheet)
        for sheet in to_remove:
            del sheets_to_check[sheet]
        return sheets_to_check
