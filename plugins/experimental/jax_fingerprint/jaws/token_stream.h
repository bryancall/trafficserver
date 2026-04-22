/** @file
 *
 * Character-delimited string token parser.
 *
 * @section license License
 *
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <cstddef>
#include <string_view>

/**
 * @brief A forward-only tokenizer that splits a string_view on a single
 *   character delimiter.
 *
 * Tokens are consumed sequentially. The underlying string_view must outlive
 * all returned token views.
 */
class TokenStream
{
public:
  /**
   * @brief Construct a TokenStream over the given view.
   *
   * @param[in] view The string to tokenize.
   * @param[in] delimiter The character on which to split tokens.
   */
  TokenStream(std::string_view view, char delimiter) : raw_content{view}, token_delimiter{delimiter} {}

  /**
   * @brief Consume and return the next token from the stream.
   *
   * The returned string_view is valid only as long as the string_view
   * passed to the constructor remains valid.
   *
   * @return A view of the next token, or an empty view if the stream
   *   is exhausted.
   */
  [[nodiscard]] std::string_view
  consume()
  {
    std::size_t const token_end{this->raw_content.find(this->token_delimiter, this->token_begin)};
    std::size_t const token_size{token_end - token_begin};
    std::string_view  result{this->raw_content.substr(this->token_begin, token_size)};
    if (token_end != std::string_view::npos) {
      this->token_begin = token_end + 1;
    } else {
      this->token_begin = this->raw_content.length();
    }
    return result;
  }

  /**
   * @brief Advance past the next token without returning it.
   */
  void
  skip()
  {
    std::size_t const token_end{this->raw_content.find(this->token_delimiter, this->token_begin)};
    this->token_begin = token_end + 1;
  }

  /**
   * @brief Check whether any tokens remain in the stream.
   *
   * @return True if the stream is exhausted, false otherwise.
   */
  bool
  empty() const
  {
    return this->token_begin >= this->raw_content.length();
  }

private:
  std::string_view raw_content;
  char             token_delimiter;
  std::size_t      token_begin{0};
};
