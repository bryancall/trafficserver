#  Licensed to the Apache Software Foundation (ASF) under one
#  or more contributor license agreements.  See the NOTICE file
#  distributed with this work for additional information
#  regarding copyright ownership.  The ASF licenses this file
#  to you under the Apache License, Version 2.0 (the
#  "License"); you may not use this file except in compliance
#  with the License.  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.

import pytest

from tools.uranium.services import ATS, ATSFactory, Curl


def configure_ats(ats_factory: ATSFactory) -> ATS:
    """Configure classic remap syntax with the float override file.

    :param ats_factory: Factory for isolated Traffic Server instances.
    """

    ats = ats_factory.create("ts")
    if not ats.plugin_exists("conf_remap.so"):
        pytest.skip("conf_remap.so is required")
    ats.write_config_file(
        "conf_remap.yaml",
        "records:\n  http:\n    background_fill_completed_threshold: !!float '0.5'\n",
    )
    ats.remap_config.add_line(
        "map http://cdn.example.com/ http://origin.example.com/ "
        f"@plugin=conf_remap.so @pparam={ats.config_directory}/conf_remap.yaml"
    )
    return ats


def test_conf_remap_float(ats_factory: ATSFactory) -> None:
    """conf_remap accepts a YAML float record with classic remap syntax.

    :param ats_factory: Factory for isolated Traffic Server instances.
    """
    _ats = configure_ats(ats_factory)

    _ats.start()
    result = _ats.traffic_ctl("config", "describe", "proxy.config.http.background_fill_completed_threshold")
    assert result.returncode == 0, result.output


SHOW_THRESHOLD_LUA = """\
function do_remap()
  local value = ts.http.config_float_get(TS_LUA_CONFIG_HTTP_BACKGROUND_FILL_COMPLETED_THRESHOLD)
  ts.http.set_resp(200, string.format("threshold=%.2f", value))
  return 0
end
"""


@pytest.mark.parametrize(
    "conf_remap_args",
    [
        pytest.param(lambda ats: "@pparam=proxy.config.http.background_fill_completed_threshold=0.25", id="inline"),
        pytest.param(lambda ats: f"@pparam={ats.config_directory}/threshold.yaml", id="yaml"),
    ],
)
def test_conf_remap_float_reaches_the_transaction(ats_factory: ATSFactory, curl: Curl, conf_remap_args) -> None:
    """A float set by conf_remap is the value the transaction reads, not its bits read as an integer.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param curl: Transport-aware curl command runner.
    :param conf_remap_args: The conf_remap parameters for the rule, given the ATS instance.
    """
    ats = ats_factory.create("ts")
    for plugin in ("conf_remap.so", "tslua.so"):
        if not ats.plugin_exists(plugin):
            pytest.skip(f"{plugin} is required")
    ats.write_config_file("threshold.yaml", "records:\n  http:\n    background_fill_completed_threshold: !!float '0.25'\n")
    ats.write_config_file("show_threshold.lua", SHOW_THRESHOLD_LUA)
    ats.remap_config.add_line(
        "map http://cdn.example.com/ http://127.0.0.1:1/ "
        f"@plugin=conf_remap.so {conf_remap_args(ats)} "
        f"@plugin=tslua.so @pparam={ats.config_directory}/show_threshold.lua"
    )

    ats.start()
    response = curl.get(ats, "/", headers={"Host": "cdn.example.com"})
    assert response.returncode == 0, response.output
    assert "threshold=0.25" in response.stdout, response.output
