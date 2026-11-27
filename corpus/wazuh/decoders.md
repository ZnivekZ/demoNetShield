---
schema_version: 1
normalization_prompt_version: 1
titulo: Decoders
producto: wazuh
tema: decoders
tipo_documento: referencia
idioma: en
referencia_origen: Wazuh documentation · Decoders
version_producto: null
url_origen: https://documentation.wazuh.com/current/user-manual/ruleset/decoders/index.html
fecha_revision: null
incidencias_conversion:
- Versión instalada del lab pendiente de verificación; fuente descargada de current.
---

# Decoders

Wazuh utilizes decoders to extract information from received log messages. Upon receiving a log message, decoders segment the information into fields to prepare them for analysis.

Wazuh decoders utilize XML syntax, enabling users to specify how log data should be parsed and normalized. The syntax typically includes elements such as `<decoder>` for defining the decoder, `<order>` to specify the decoding sequence, and `<regex>` for defining regular expressions for pattern matching. For more information, take a look at the [decoder syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html) documentation.

Decoders operate in two phases: pre-decoding and decoding. During the pre-decoding phase, general information such as a timestamp, hostname, and program name are extracted when a syslog-like header is present. This initial extraction provides essential context for further analysis. In the subsequent decoding phase, decoders parse and interpret the remaining log data, extracting additional relevant information. They play a crucial role in parsing and interpreting log data, allowing Wazuh to understand and respond to different types of events.

While Wazuh has a built-in [JSON decoder](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html) dedicated to logs in JSON format, it also offers a range of other out-of-the-box decoders tailored to various log formats commonly encountered in different environments. Furthermore, users have the flexibility to create custom decoders for formats not covered by the out-of-the-box options. The following sections provide detailed insights into both the functionality of the built-in JSON decoder and the process of creating and utilizing [custom decoders](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/custom.html).
