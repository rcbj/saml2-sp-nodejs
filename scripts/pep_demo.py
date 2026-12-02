# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The demo policy the live scripts share with scripts/configure-iya-sts.ts.

The ALFA is the same text ordersPolicy() builds. Catalogue subject.acr is urn:example:acr.
"""

ACR_ATTRIBUTE = "urn:example:acr"
TEST_ATTRIBUTE = "attr1"
TEST_ATTRIBUTE_VALUE = "abc123"
TEST_ATTRIBUTE_ID = "urn:sts:xacml:attribute:attr1"
ATTRIBUTE_PROTECTED = "attribute-protected"
PEP_KEY = "generated/pep-key.pem"


def orders_policy(namespace="samlspdemo", read_effect="permit"):
    """The demo application's own policy. read on an order is read_effect and, when that is
    permit, also needs an AuthnContextClassRef. read on attribute-protected needs attr1 = abc123."""
    needs_acr = "                condition integerGreaterThan(stringBagSize(acr), 0)\n" if read_effect == "permit" else ""
    return (
        f"namespace {namespace} {{\n"
        '    attribute action { category = actionCat id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }\n'
        '    attribute kind { category = resourceCat id = "urn:sts:xacml:authzen:resource-type" type = string }\n'
        f'    attribute acr {{ category = subjectCat id = "{ACR_ATTRIBUTE}" type = string }}\n'
        f'    attribute {TEST_ATTRIBUTE} {{ category = subjectCat id = "{TEST_ATTRIBUTE_ID}" type = string }}\n'
        f"    policy {namespace}Orders {{\n"
        f'        id = "urn:saml-sp-demo:{namespace}:orders"\n'
        "        apply firstApplicable\n"
        "        rule readAnOrder {\n"
        f"            {read_effect}\n"
        '            target clause action == "read"\n'
        '            target clause kind == "order"\n'
        f"{needs_acr}"
        "        }\n"
        "        rule readAttributeProtected {\n"
        "            permit\n"
        '            target clause action == "read"\n'
        f'            target clause kind == "{ATTRIBUTE_PROTECTED}"\n'
        f'            target clause {TEST_ATTRIBUTE} == "{TEST_ATTRIBUTE_VALUE}"\n'
        "        }\n"
        "        rule nothingElse {\n"
        "            deny\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
