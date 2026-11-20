<img src="assets/logo.png" alt="logo" style="zoom:35%;" />

# TLSAssistant v3

**TLSAssistant v3.2** is the latest version of TLSAssistant, a modular state-of-the-art TLS analyzer, extensible with new features and capable of streamlining the mitigation process of known and newly discovered TLS attacks even for non-expert users. The companion page, containing additional details, can be found [here](https://st.fbk.eu/tools/TLSAssistant/).

The latest release improves and enhances the compliance analysis by offering a new scoring system and introduces several under-the-hood improvements that increase the analysis speed, provide more accurate results, and reduce the space required to deploy the framework.

Moreover, thanks to the recent updates to our [compliance dataset](https://github.com/stfbk/tls-compliance-dataset), TLSAssistant is now able to verify server compliance against four new guidelines from:

- **ACN**, the Italian National Cybersecurity Agency,
- **CNSA**, the Commercial National Security Algorithm Suite provided by US' NSA,
- **ENISA**, the European Union Agency for Cybersecurity, and
- **TLSRef**, formerly known as [Mozilla Server Side TLS](https://wiki.mozilla.org/Security/Server_Side_TLS).

These and more features are now showcased in our latest [blogpost](https://st.fbk.eu/tools/TLSAssistant/blog/2026-10-02_new_tlsassistant_release) and in the new playlist of demo recordings available on [Youtube](https://www.youtube.com/watch?v=hi72cvoV__4&list=PLLCelDM1fnkKnKr3qle1FukK90gIwoZHX).


## Features
<details>

<summary>Compliance analysis</summary>

![compliance_report](assets/report_compliance.png)
*Compliance analysis report*

TLSAssistant is able to perform an automated compliance analysis against eight agency-issued technical guidelines:
- **ACN** [v2.0](https://www.acn.gov.it/portale/documents/20119/85999/ACN_LG_Transport_Layer_Security_TLS.pdf)
- **AgID** [ver.2020-01](https://cert-agid.gov.it/wp-content/uploads/2020/11/AgID-RACCSECTLS-01.pdf)
- **ANSSI** [v1.2](https://cyber.gouv.fr/sites/default/files/2017/07/anssi-guide-recommandations_de_securite_relatives_a_tls-v1.2.pdf)
- **BSI** [TR-02102-2](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.html) and [TR-03116-4](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR03116/BSI-TR-03116-4.html)
- **CNSA** [1.0](https://media.defense.gov/2021/Sep/27/2002862527/-1/-1/0/CNSS%20WORKSHEET.PDF) and [2.0](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF)
- **ENISA** [v2.0](https://certification.enisa.europa.eu/document/download/a845662b-aee0-484e-9191-890c4cfa7aaa_en?filename=ECCG%20Agreed%20Cryptographic%20Mechanisms%20version%202.pdf)
- **NIST** [SP 800-52 Rev. 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf) (and related)
- **TLSRef** [v6.0](https://docs.tlsref.org/server-side-tls.html)

It supports the following use-cases:
- **compare-to-one** - compare an already existing configuration against a single guideline. The output consists of a report that highlights the differences between the current and the target configuration and guides the system administrator towards closing the gap;
- **compare-to-many** - similar to the *compare-to-one* but considering multiple guidelines;
- **generate-after-one** - generate a working configuration compliant with a single guideline, taking into account any additional narrowing set by the user;
- **generate-after-many** - similar to the *generate-after-one* but considering multiple guidelines.

</details>
<details>

<summary>Vulnerability analysis</summary>

![vulnerability_report](assets/report_vuln.png)
*Vulnerability analysis report*

TLSAssistant is capable of identifying a wide range of TLS vulnerabilities and generating actionable reports that can assist the system administrators in correctly and easily fixing their configurations.

The list of detectable issues is:
- Android applications (.apk)
  - Accepting all SSL certificates
  - Allow all hostname
  - Certificate or keyStore disclosure
  - Crypto ECB ciphers
  - Debuggable application
  - Default HTTP scheme
  - Insecure connection
  - Insecure HostnameVerifier
  - Insecure SocketFactory
  - Insecure Socket
  - Invalid server certificate
  - Obfuscated Code
  - SSL GetInsecure Method
  - Weak Algorithms
  - WebView SSL Errors
- iOS applications (.ipa)
  - Allow HTTP Plist
  - Insecure connection Plist
  - Insecure TLS version Plist
  - No forward secrecy Plist
  - Weak crypto
- Webservers
  - 3SHAKE
  - ALPACA
  - BEAST
  - BREACH
  - CCS Injection
  - Certificate Transparency
  - CRIME
  - DROWN
  - FREAK
  - Heartbleed
  - HSTS preloading
  - HSTS set
  - HTTPS enforced
  - LOGJAM
  - LUCKY13
  - BAR MITZVAH
  - RC4 NOMORE
  - Padding oracle (SSL and TLS POODLE)
  - Perfect Forward Secrecy
  - RACCOON
  - SSL RENEGOTIATION
  - ROBOT
  - SLOTH
  - SWEET32
  - TICKETBLEED

</details>

## Download

> [!TIP]
> The recommended usage method is the pre-built Docker image provided by GitHub. You can fetch it using the following command
>
> ```bash
> docker pull ghcr.io/stfbk/tlsassistant:v3.2
> ```
> and then run it 
> ```bash
> docker run --rm -v ${PWD}/results:/tlsassistant/results -t ghcr.io/stfbk/tlsassistant:v3.2 -s www.fbk.eu
> ```

However, if you want to install the dependencies on the system, you can use one of the following building methods:
### One Liner
To install the tool (in a virtual environment), execute the following command:
```bash
sudo apt update && sudo apt install git python3-dev python3-pip python3-venv -y && git clone https://github.com/stfbk/tlsassistant.git && cd tlsassistant && python3 -m venv venv && source venv/bin/activate && pip3 install -r requirements.txt && python3 install.py -v
```
<details>

<summary>Show single steps</summary>

0. Install git
```bash
sudo apt update && sudo apt-get install git -y
```
1. Download the tool by running

```bash
git clone https://github.com/stfbk/tlsassistant.git && cd tlsassistant
```
2. Install python
  ```bash
  sudo apt update && sudo apt-get install python3-dev python3-pip python3-venv -y
  ```
3. Optional but recommended: Create a virtual environment
  ```bash
  python3 -m venv venv
  ```
  and activate the virtual environment
  ```bash
  source venv/bin/activate
  ```
4. Install the requirements
  ```bash
  pip3 install -r requirements.txt
  ```
5. Run the installer
  ```bash
  python3 install.py
  ```
</details>

---

### Docker

Recommended for non-Ubuntu users:

Since the TLSAssistant installer uses APT and autonomously installs its dependencies, you can use the provided Dockerfile to autonomously build the image

<details>
<summary>Show commands</summary>

clone the repository:

```bash
  git clone https://github.com/stfbk/tlsassistant.git && cd tlsassistant
```
Build the docker image:
```bash
  docker build -t tlsassistant .
```
Run the docker image:

```bash
docker run --rm -v ${PWD}/results:/tlsassistant/results -t tlsassistant -s www.fbk.eu
```
add all the `args` that we want to pass after the `tlsassistant` keyword.


We can use the `-v` flag to mount directories with the TLS configuration files.

```bash
docker run --rm -v ${PWD}/results:/tlsassistant/results -v ${PWD}/configurations_to_mount:/tlsassistant/config_mounted -t tlsassistant -f config_mounted/apache.conf
```
</details>

## Usage
```bash
python3 run.py -h
```
<details>

<summary>Show all the available attributes</summary>

```
usage: TLSAssistant [-h] [--version] [-v] [--openssl OPENSSL | --ignore-openssl] [-ot {pdf,html}] [-o OUTPUT] [--group-by {host,module}]
                    (-s SERVER | -f FILE | -d DOMAIN_FILE | -l [LIST] | -a APP) [--apply-fix [APPLY_FIX]] [--resolve-ip] [-c CONFIGURATION | -m CONFIGURATION [CONFIGURATION ...]]
                    [-e EXCLUDE [EXCLUDE ...]] [--stix] [--webhook [WEBHOOK]] [--prometheus [PROMETHEUS]] [--config_type {apache,nginx,auto}] [--guidelines COMPLIANCE_ARGS] [--apache]
                    [--security COMPLIANCE_ARGS] [--output_config COMPLIANCE_ARGS] [--certificate_index COMPLIANCE_ARGS] [--custom_guidelines COMPLIANCE_ARGS] [--use_cache] [--clean] [--no_psk]

TLSAssistant Help

optional arguments:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
  -v, --verbosity       increase output verbosity
  --openssl OPENSSL, --openssl-version OPENSSL
                        Add openSSL version to consider if configuration analysis is asked.
  --ignore-openssl      During configuration analysis, ignore openssl version completely.
  -ot {pdf,html}, --output-type {pdf,html}
                        The type of the report output.
                        Output type can be omitted and can be obtained by --output extension.
  -o OUTPUT, --output OUTPUT
                        Set report path.
  --group-by {host,module}
                        Choose how to group results by.
  -s SERVER, --server SERVER
                        The hostname, target of the analysis.
  -f FILE, --file FILE  The configuration to analyze.
  -d DOMAIN_FILE, --domain_file DOMAIN_FILE
                        The file path which has the hostname to analyze.
  -l [LIST], --list [LIST]
                        List all modules or print help of a module.
                        For example: -l freak
  -a APP, --app APP     The apk/ipa path, target of the analysis.
  --apply-fix [APPLY_FIX]
                        Apply fix in the current configuration.
                        Provide a path if using -s. For example:
                          python3 run.py -s fbk.eu --apply-fix myconf.conf
  --resolve-ip
                        Resolve the hostname to an IP before the analysis. Useful when the target is a local/Docker hostname that would otherwise get a 'www.' prefix prepended (e.g., testbed containers).                        
  -c CONFIGURATION, --conf CONFIGURATION, --configuration CONFIGURATION
                        Configuration path.
  -m CONFIGURATION [CONFIGURATION ...], --modules CONFIGURATION [CONFIGURATION ...]
                        List of modules to run. For example:
                          -m breach crime freak
  -e EXCLUDE [EXCLUDE ...], --exclude EXCLUDE [EXCLUDE ...]
                        List of modules to exclude. For example:
                          -e breach crime
  --stix                Generate STIX2 compliant output.
  --webhook [WEBHOOK]   Add a webhook url to send the results.
  --prometheus [PROMETHEUS]
                        Generate the prometheus output in a default path or in the specified path.
  --config_type {apache,nginx,auto}
                        Define the type of configuration to analyze.
  --guidelines COMPLIANCE_ARGS
                        A string containing the names of the guidelines that should be checked in the form: 'guideline_profile_variant' in the case of multiple guidelines they should be comma separated. Use "list" for a set of valid strings and "aliases" for a list of aliases.
  --apache              Default to False. If True the output configuration will have apache syntax, if false nginx will be used.
  --security COMPLIANCE_ARGS
                        Default to True. If False, the legacy level priority will be used.
  --output_config COMPLIANCE_ARGS
                        Where to save the output configuration file, only needed for generate one/many.
  --certificate_index COMPLIANCE_ARGS
                        The index of the certificate to use for the analysis, only needed if the website has multiple certificates. Defaults to 1 (first certificate).
  --custom_guidelines COMPLIANCE_ARGS
                        A path to a custom guideline file, only needed if the user wants to use a custom guideline.
  --use_cache           Default to False. If True the program will use the cached testssl analysis, if False the cache will be ignored.
  --clean               Default to False. If True the program will remove the cached testssl analysis for this host.
  --no_psk              Default to False. If True the program will not consider PSK ciphersuites during analysis.

```
</details>



### Available analysis types
The various types of analysis that can (currently) be performed are:
<details>

<summary>Show</summary>

### Single Host
Since most of the vulnerabilities analyzed by the tool are covered by testssl.sh tool, we decided to make the analysis more efficient by performing a pre-analysis to populate a cache with its result. These will be used by the corresponding testssl.sh modules such as POODLE (an attack that exploits the availability of SSLv3 to downgrade the strength of the connection), during current and future analysis. Thus, in Step 3a the arguments of each individual module related to testssl.sh are obtained. These arguments will be provided to the method in order to perform the testssl.sh pre-analysis and populate the cache with the results. Once this is done, the individual modules are executed (Step 3b) and mitigations added if vulnerable.

### Single APK
Each Android-related module, such as Unsecure TrustManager (which evaluates if a custom implementation may be exploited to break certificate validation), runs the analysis (Step 3b) on the provided APK.

### Multiple Hosts
We perform a Single Host analysis on each one of the domains specified in an input list. Each result is concatenated and provided to the Output module as a single output.	

### TLS Configuration and Fixes
If a configuration file is provided, a WhiteBox analysis is performed by loading the TLS configuration into memory and performing a complete check of all available modules (Step 3b). Otherwise, if a configuration file is provided along with a valid hostname, a singlehost analysis is performed and then the fixes are integrated in the provided TLS configuration. We refer to this analysis as Hybrid: we perform a BlackBox analysis on the hostname and then we apply the fixes on the configuration file.
</details>


### Examples 
<details>
<summary>Show advanced examples</summary>

- Perform a **server** analysis

```bash
python3 run.py -s fbk.eu
```
<sub>If no configuration or module list provided, `default_server.json` is loaded.</sub>

- Perform a **configuration file** analysis

Here we specify the openssl version of the system which runs the web server.
```bash
python3 run.py -f my_apache_conf.conf --openssl 1.1.1
```

We can also **ignore the openssl version**, assuming the weakest version:
```bash
python3 run.py -f my_apache_conf.conf --ignore-openssl
```

- Perform a **TLS configuration file** analysis and **apply fixes**

By default, the configuration analyzed is changed in place.
```bash
python3 run.py -f my_apache_conf.conf --apply-fix
```

We can specify an **output** path of the fixed configuration:

```bash
python3 run.py -f my_apache_conf.conf --apply-fix my_output_conf.conf
```
- Perform an analysis by **selecting modules**

```bash
python3 run.py -s fbk.eu -m breach crime freak poodle hsts_preloading
```

Or by selecting a **TLSAssistant configuration file**:

```bash
python3 run.py -s fbk.eu -c default_server.json 
```

We can also **exclude some modules** without editing the configuration file:

```bash
python3 run.py -s fbk.eu -c default_server.json -e hsts_preloading
```

get the **full module list** with:
```bash
python3 run.py -l
```

- Perform an analysis with **subdomain enumeration**

```bash
python3 run.py -s *.fbk.eu
```

- Perform an analysis on a **.apk/.ipa file**

```bash
python3 run.py -a my_app[.apk/.ipa]
```

<sub>If no configuration or module list provided, `default_android.json` is loaded.</sub>

- Analyze **all domains in a file** (one per line, including subdomains enumeration)

Assuming the file `domains_list.log` looks like this:
```
music.amazon.it
facebook.com
*.fbk.eu
```
we execute:

```bash
python3 run.py -d domains_list.log
```

- Check the **compliance** of an existing deployment against AgID TLS guidelines

```bash
python3 run.py -m compare_one --guidelines agid -s www.example.com --ignore-openssl
```

- Generate a new configuration, already **compliant** with NIST guidelines

```bash
python3 run.py -m generate_one --guidelines nist --output_conf compliant_config.conf --openssl-version 3.0.2 -s placeholder
```

</details>


### Available analysis modules

<details>
<summary>Show modules list</summary>

```bash
python3 run.py -l
```

Results:

```
Here's a list of all the modules available:
Android:
        accepting_all_certificates
        allow_all_hostname
        certificate_keystore_disclosure
        crypto_ecb_cipher
        debuggable_application
        default_scheme_http
        insecure_connection
        insecure_hostname_verifier
        insecure_socket_factory
        insecure_socket
        invalid_server_certificate
        obfuscated_code
        ssl_getinsecure_method
        weak_algorithms
        webview_ssl_errors
Compliance:
        compare_one
        compare_many
        generate_one
        generate_many
iOS:
        allow_http_plist
        insecure_connection_plist
        allow_tls_version_plist
        no_forward_secrecy_plist
        weak_crypto
Server:
        3shake
        alpaca
        beast
        breach
        ccs_injection
        certificate_transparency
        crime
        drown
        freak
        heartbleed
        hsts_preloading
        hsts_set
        https_enforced
        logjam
        lucky13
        mitzvah
        nomore
        padding_oracle
        pfs
        sslpoodle
        tlspoodle
        raccoon
        renegotiation
        robot
        sloth
        sweet32
        ticketbleed
Use 
        -l module_name
 to read the details.
```

</details>

---

## How to contribute
Please refer to the related [Wiki](https://github.com/stfbk/tlsassistant/wiki) page.

## Related projects
- [TLS Compliance Dataset](https://github.com/stfbk/tls-compliance-dataset) is the result of the collection, translation, standardization, and structuring of a series of technical requirements derived from the guidelines of seven cybersecurity agencies. It is offered as an auditable database and leveraged for TLSAssistant compliance analyses.


## External projects

- Employed in the context of the industrial collaboration with [IPZS](https://www.ipzs.it)/F&C.

- Integrated in the Horizon 2020 [FINSEC project](https://www.finsec-project.eu/).

- Listed as software of interest for the [Italian Public Administrations](https://catalogo-software.developers.italia.it/software/e39901be-aa38-4fa9-a98c-25ff819f3101) and [European Public Services](https://interoperable-europe.ec.europa.eu/eu-oss-catalogue/solutions/tlsassistant).

- Available as an [appliance](https://github.com/stfbk/tlsassistant-one) in the OpenNebula Marketplace. [[Blogpost](https://st.fbk.eu/tools/TLSAssistant/blog/2026-11-20_tlsassistant_x_opennebula)]


## License

```
Copyright 2019, Fondazione Bruno Kessler

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

Developed within the [Security & Trust](https://st.fbk.eu/) research unit, part of the [Center for Cybersecurity](https://cs.fbk.eu/)  at [Fondazione Bruno Kessler](https://www.fbk.eu/en/) (Italy)

