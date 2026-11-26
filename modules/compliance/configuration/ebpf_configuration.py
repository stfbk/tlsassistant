import os
from pathlib import Path

from modules.compliance.configuration.configuration_base import ConfigurationMaker


class EbpfConfiguration(ConfigurationMaker):
    """
    This class is responsible for creating a configuration file that can later be used in eBPF.
    Instead of using the names of the elements, it uses their IANA code. The output is in bytes.
    """

    def __init__(self, file: Path = None, openssl_version: str = "1.1.1"):
        super().__init__("ebpf", openssl_version)
        self._string_to_add = b""
        if file:
            self._logger.warning(
                "Loading configuration file is not supported for eBPF")
        self._output_dict["prepare_output_dict"] = False

    def _load_template(self):
        with open(self._config_template_path, "rb") as f:
            self._template = f.read()

    def _write_to_file(self):
        if not os.path.isfile(self._config_template_path):
            raise FileNotFoundError("Invalid template file")
        with open(self._config_output, "wb") as f:
            f.write(self._template + self._string_to_add)

    def get_conf_data(self, dictionary):
        raise NotImplementedError(
            "The eBPF configuration class is only used to create a configuration file")

    def add_configuration_for_field(self, field, field_rules, data, columns, guideline):
        config_field = self.mapping.get(field, None)
        name_index = columns.index("name")
        level_index = columns.index("level")
        condition_index = columns.index("condition")
        self._output_dict[field] = {}
        if config_field is None:
            # This field isn't available with this configuration
            return
        tmp_string = ""
        field_rules = self._specific_rules.get(field, field_rules)
        tmp_string = self._prepare_field_string(tmp_string, field, field_rules, name_index, level_index, condition_index,
                                                columns, data, config_field, guideline)
        if tmp_string and tmp_string[-1] == ":":
            tmp_string = tmp_string[:-1]
        # this check prevents adding a field without any value
        if len(tmp_string) != len(config_field) + 1:
            replacements = field_rules.get("replacements", {})
            for string, replacement in replacements.items():
                tmp_string = tmp_string.replace(string, replacement)
            tmp_string, comment = self.perform_post_actions(
                field_rules, tmp_string, guideline)
            if not isinstance(tmp_string, bytes):
                tmp_string = tmp_string.encode()
            if comment:
                self._logger.info(
                    f"Comment: {comment}\nWas not added because eBPF generator does not support them")
                comment = ""
            self._string_to_add += int(config_field).to_bytes(1,
                                                              "big") + tmp_string

    def remove_field(self, field, name):
        unmapped_field = self.reverse_mapping.get(field, None)
        field_rules = self._specific_rules.get(unmapped_field, {})
        replacements = field_rules.get("replacements", {})
        for string, replacement in replacements.items():
            name = name.replace(string, replacement)
        name = self.perform_post_actions(field_rules, name, None)[0]
        name_length = int.from_bytes(name[:2], byteorder="big")
        name = name[2:]
        field_pos, field_len = self._find_sheet_index_and_length(field)
        current_field = self._string_to_add[field_pos:field_pos + field_len + 3]
        current_field_split = [current_field[i:i + name_length]
                               for i in range(3, len(current_field[3:]), name_length)]
        if name not in current_field_split:
            return False
        current_field_split.remove(name)
        new_field = b"".join(current_field_split)
        new_field_len = len(new_field).to_bytes(2, byteorder="big")
        new_field = int(field).to_bytes(1, "big") + new_field_len + new_field
        self._string_to_add = self._string_to_add.replace(
            current_field, new_field)

    def _find_sheet_index_and_length(self, field):
        i = 0
        field = int(field)
        while i < len(self._string_to_add):
            actual_sheet = self._string_to_add[i]
            actual_length = self._string_to_add[i + 1:i + 3]
            if actual_sheet == field:
                break
            i += 3 + int.from_bytes(actual_length, byteorder="big")
        return i, int.from_bytes(actual_length, byteorder="big")
