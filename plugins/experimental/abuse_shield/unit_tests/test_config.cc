/** @file

  Unit tests for abuse_shield plugin configuration and rate-limited IP policy.

  @section license License

  Licensed to the Apache Software Foundation (ASF) under one or more contributor license
  agreements.  See the NOTICE file distributed with this work for additional information regarding
  copyright ownership.  The ASF licenses this file to you under the Apache License, Version 2.0
  (the "License"); you may not use this file except in compliance with the License.  You may obtain
  a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software distributed under the License
  is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
  or implied. See the License for the specific language governing permissions and limitations under
  the License.
*/

#include "../config.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <system_error>

void
TSError(const char *fmt, ...)
{
  va_list args;
  va_start(args, fmt);
  std::vfprintf(stderr, fmt, args);
  va_end(args);
  std::fputc('\n', stderr);
}

namespace
{

class TempConfig
{
public:
  TempConfig()
  {
    auto suffix = std::chrono::steady_clock::now().time_since_epoch().count();
    dir_        = std::filesystem::temp_directory_path() / ("abuse_shield_config_test_" + std::to_string(suffix));
    std::filesystem::create_directories(dir_);
  }

  ~TempConfig()
  {
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
  }

  std::filesystem::path
  write(const std::string &name, const std::string &content) const
  {
    auto          path = dir_ / name;
    std::ofstream file(path);
    REQUIRE(file.good());
    file << content;
    REQUIRE(file.good());
    return path;
  }

private:
  std::filesystem::path dir_;
};

std::string
yaml_path(const std::filesystem::path &path)
{
  return "\"" + path.string() + "\"";
}

} // namespace

using namespace abuse_shield;

TEST_CASE("Config parses rate-limited IP lists and selects metric-specific tiers", "[abuse_shield][config]")
{
  TempConfig files;

  auto trusted         = files.write("trusted.yaml", R"(
trusted_ips:
  - 198.51.100.8
)");
  auto rate_limited    = files.write("rate_limited.yaml", R"(
rate_limited_ips:
  - 203.0.113.0/24
)");
  auto h2_rate_limited = files.write("h2_rate_limited.yaml", R"(
rate_limited_ips:
  - 2001:db8:1::/48
)");

  std::ostringstream config_yaml;
  config_yaml << R"(
global:
  trusted_ips_file: )"
              << yaml_path(trusted) << R"(

rules:
  - name: "ordinary_req"
    filter:
      max_req_rate: 50
    action: [log, block]

  - name: "rate_limited_req"
    filter:
      max_req_rate: 500
      req_burst_multiplier: 2.0
      rate_limited_ips_file: )"
              << yaml_path(rate_limited) << R"(
    action: [log]

  - name: "ordinary_conn"
    filter:
      max_conn_rate: 10
    action: [log, block]

  - name: "rate_limited_h2"
    filter:
      max_h2_error_rate: 25
      rate_limited_ips_file: )"
              << yaml_path(h2_rate_limited) << R"(
    action: [log]

enabled: true
)";
  auto config_path = files.write("abuse_shield.yaml", config_yaml.str());

  auto config = Config::parse(config_path.string());
  REQUIRE(config);

  std::string error_msg;
  REQUIRE(config->validate(error_msg));
  REQUIRE(config->rules().size() == 4);

  swoc::IPAddr trusted_ip{"198.51.100.8"};
  swoc::IPAddr rate_limited_ip{"203.0.113.10"};
  swoc::IPAddr normal_ip{"192.0.2.10"};
  swoc::IPAddr rate_limited_h2_ip{"2001:db8:1::1"};

  CHECK(config->is_trusted(trusted_ip));
  CHECK(config->is_rate_limited_for_metric(rate_limited_ip, RateMetric::REQUEST));
  CHECK_FALSE(config->is_rate_limited_for_metric(rate_limited_ip, RateMetric::CONNECTION));
  CHECK(config->is_rate_limited_for_metric(rate_limited_h2_ip, RateMetric::H2_ERROR));

  CHECK_FALSE(config->rule_applies_to_ip(config->rules()[0], rate_limited_ip));
  CHECK(config->rule_applies_to_ip(config->rules()[1], rate_limited_ip));
  CHECK(config->rule_applies_to_ip(config->rules()[2], rate_limited_ip));

  RateLimit rate_limited_req_limit = config->rate_limit_for(rate_limited_ip, RateMetric::REQUEST);
  CHECK(rate_limited_req_limit.max_rate == 500);
  CHECK(rate_limited_req_limit.burst_multiplier == 2.0);

  RateLimit normal_req_limit = config->rate_limit_for(normal_ip, RateMetric::REQUEST);
  CHECK(normal_req_limit.max_rate == 50);
  CHECK(normal_req_limit.burst_multiplier == 1.0);

  RateLimit rate_limited_conn_limit = config->rate_limit_for(rate_limited_ip, RateMetric::CONNECTION);
  CHECK(rate_limited_conn_limit.max_rate == 10);
  CHECK(rate_limited_conn_limit.burst_multiplier == 1.0);
}

TEST_CASE("Config excludes ordinary combined rules when any used metric is rate-limited", "[abuse_shield][config]")
{
  TempConfig files;

  auto rate_limited = files.write("rate_limited.yaml", R"(
rate_limited_ips:
  - 203.0.113.0/24
)");

  std::ostringstream config_yaml;
  config_yaml << R"(
rules:
  - name: "ordinary_combined"
    filter:
      max_req_rate: 10
      max_conn_rate: 5
    action: [log, block]

  - name: "rate_limited_req"
    filter:
      max_req_rate: 100
      rate_limited_ips_file: )"
              << yaml_path(rate_limited) << R"(
    action: [log]

  - name: "ordinary_conn_only"
    filter:
      max_conn_rate: 20
    action: [log, block]

enabled: true
)";
  auto config_path = files.write("abuse_shield.yaml", config_yaml.str());

  auto config = Config::parse(config_path.string());
  REQUIRE(config);

  swoc::IPAddr rate_limited_ip{"203.0.113.10"};
  swoc::IPAddr normal_ip{"192.0.2.10"};

  CHECK_FALSE(config->rule_applies_to_ip(config->rules()[0], rate_limited_ip));
  CHECK(config->rule_applies_to_ip(config->rules()[2], rate_limited_ip));

  RateLimit rate_limited_req_limit = config->rate_limit_for(rate_limited_ip, RateMetric::REQUEST);
  CHECK(rate_limited_req_limit.max_rate == 100);

  RateLimit rate_limited_conn_limit = config->rate_limit_for(rate_limited_ip, RateMetric::CONNECTION);
  CHECK(rate_limited_conn_limit.max_rate == 20);

  RateLimit normal_req_limit = config->rate_limit_for(normal_ip, RateMetric::REQUEST);
  CHECK(normal_req_limit.max_rate == 10);

  RateLimit normal_conn_limit = config->rate_limit_for(normal_ip, RateMetric::CONNECTION);
  CHECK(normal_conn_limit.max_rate == 5);
}

TEST_CASE("Config accepts trusted_ips as a legacy rate-limited IP list key", "[abuse_shield][config]")
{
  TempConfig files;

  auto rate_limited = files.write("rate_limited.yaml", R"(
trusted_ips:
  - 203.0.113.0/24
)");

  std::ostringstream config_yaml;
  config_yaml << R"(
rules:
  - name: "rate_limited_req"
    filter:
      max_req_rate: 100
      rate_limited_ips_file: )"
              << yaml_path(rate_limited) << R"(
    action: [log]

enabled: true
)";
  auto config_path = files.write("abuse_shield.yaml", config_yaml.str());

  auto config = Config::parse(config_path.string());
  REQUIRE(config);

  swoc::IPAddr rate_limited_ip{"203.0.113.10"};
  CHECK(config->is_rate_limited_for_metric(rate_limited_ip, RateMetric::REQUEST));
}

TEST_CASE("Config rejects rate-limited IP files that do not use an accepted IP list key", "[abuse_shield][config]")
{
  TempConfig files;

  auto rate_limited = files.write("rate_limited.yaml", R"(
unexpected_ips:
  - 203.0.113.0/24
)");

  std::ostringstream config_yaml;
  config_yaml << R"(
rules:
  - name: "rate_limited_req"
    filter:
      max_req_rate: 100
      rate_limited_ips_file: )"
              << yaml_path(rate_limited) << R"(
    action: [log]

enabled: true
)";
  auto config_path = files.write("abuse_shield.yaml", config_yaml.str());

  CHECK_FALSE(Config::parse(config_path.string()));
}
