use super::*;

/// trailing characters after a closing quote).
fn parse_csv_records(csv: &str) -> Result<Vec<(usize, Vec<String>)>, CoordinatorError> {
    let mut records = Vec::new();
    let mut current_row = Vec::new();
    let mut current_field = String::new();
    let mut chars = csv.chars().peekable();
    let mut in_quotes = false;
    let mut field_was_quoted = false;
    let mut after_closing_quote = false;
    let mut field_started = false;
    let mut line_no = 1usize;
    let mut row_start_line = 1usize;

    let finalize_field = |row: &mut Vec<String>,
                          field: &mut String,
                          was_quoted: &mut bool,
                          after_quote: &mut bool,
                          started: &mut bool| {
        if *was_quoted {
            row.push(std::mem::take(field));
        } else {
            row.push(field.trim().to_string());
            field.clear();
        }
        *was_quoted = false;
        *after_quote = false;
        *started = false;
    };

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                    after_closing_quote = true;
                }
            } else {
                if ch == '\n' {
                    line_no += 1;
                }
                current_field.push(ch);
            }
        } else if after_closing_quote {
            match ch {
                ',' => {
                    finalize_field(
                        &mut current_row,
                        &mut current_field,
                        &mut field_was_quoted,
                        &mut after_closing_quote,
                        &mut field_started,
                    );
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    finalize_field(
                        &mut current_row,
                        &mut current_field,
                        &mut field_was_quoted,
                        &mut after_closing_quote,
                        &mut field_started,
                    );
                    if !current_row.is_empty() {
                        records.push((row_start_line, std::mem::take(&mut current_row)));
                    }
                    line_no += 1;
                    row_start_line = line_no;
                }
                '\n' => {
                    finalize_field(
                        &mut current_row,
                        &mut current_field,
                        &mut field_was_quoted,
                        &mut after_closing_quote,
                        &mut field_started,
                    );
                    if !current_row.is_empty() {
                        records.push((row_start_line, std::mem::take(&mut current_row)));
                    }
                    line_no += 1;
                    row_start_line = line_no;
                }
                _ => {
                    return Err(CoordinatorError::CsvParse {
                        line: line_no,
                        message: "unexpected character after closing quote".into(),
                    });
                }
            }
        } else {
            match ch {
                ',' => {
                    finalize_field(
                        &mut current_row,
                        &mut current_field,
                        &mut field_was_quoted,
                        &mut after_closing_quote,
                        &mut field_started,
                    );
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    if !current_row.is_empty() || !current_field.trim().is_empty() {
                        finalize_field(
                            &mut current_row,
                            &mut current_field,
                            &mut field_was_quoted,
                            &mut after_closing_quote,
                            &mut field_started,
                        );
                        records.push((row_start_line, std::mem::take(&mut current_row)));
                    } else {
                        current_field.clear();
                        field_started = false;
                    }
                    line_no += 1;
                    row_start_line = line_no;
                }
                '\n' => {
                    if !current_row.is_empty() || !current_field.trim().is_empty() {
                        finalize_field(
                            &mut current_row,
                            &mut current_field,
                            &mut field_was_quoted,
                            &mut after_closing_quote,
                            &mut field_started,
                        );
                        records.push((row_start_line, std::mem::take(&mut current_row)));
                    } else {
                        current_field.clear();
                        field_started = false;
                    }
                    line_no += 1;
                    row_start_line = line_no;
                }
                '"' if !field_started => {
                    in_quotes = true;
                    field_was_quoted = true;
                    field_started = true;
                    current_field.clear();
                }
                '"' => {
                    return Err(CoordinatorError::CsvParse {
                        line: line_no,
                        message: "unexpected quote inside unquoted field".into(),
                    });
                }
                _ => {
                    if !ch.is_whitespace() {
                        field_started = true;
                    }
                    current_field.push(ch);
                }
            }
        }
    }

    if in_quotes {
        return Err(CoordinatorError::CsvParse {
            line: line_no,
            message: "unterminated quoted field".into(),
        });
    }
    if !current_row.is_empty() || field_was_quoted || !current_field.trim().is_empty() {
        finalize_field(
            &mut current_row,
            &mut current_field,
            &mut field_was_quoted,
            &mut after_closing_quote,
            &mut field_started,
        );
        records.push((row_start_line, current_row));
    }
    Ok(records)
}

/// Parses a corporate obligations CSV with exact header
/// `obligation_id,payer_id_hex,payee_id_hex,amount_base_units`.
pub fn parse_obligations_csv(csv: &str) -> Result<Vec<CorporateObligationInput>, CoordinatorError> {
    let mut out = Vec::new();
    let mut seen_ids = BTreeSet::new();
    for (rec_idx, (line_no, cols)) in parse_csv_records(csv)?.into_iter().enumerate() {
        if rec_idx == 0
            && cols.len() == 4
            && cols[0] == "obligation_id"
            && cols[1] == "payer_id_hex"
            && cols[2] == "payee_id_hex"
            && cols[3] == "amount_base_units"
        {
            continue;
        }
        if cols.len() != 4 {
            return Err(CoordinatorError::CsvParse {
                line: line_no,
                message: "expected 4 columns".into(),
            });
        }
        if cols[0].is_empty() || !seen_ids.insert(cols[0].clone()) {
            return Err(CoordinatorError::CsvParse {
                line: line_no,
                message: "empty or duplicate obligation_id".into(),
            });
        }
        let payer_id: Identifier = hex::decode(&cols[1])
            .map_err(|e| CoordinatorError::CsvParse {
                line: line_no,
                message: format!("invalid payer hex: {e}"),
            })?
            .try_into()
            .map_err(|_| CoordinatorError::CsvParse {
                line: line_no,
                message: "payer_id must be 32 bytes".into(),
            })?;
        let payee_id: Identifier = hex::decode(&cols[2])
            .map_err(|e| CoordinatorError::CsvParse {
                line: line_no,
                message: format!("invalid payee hex: {e}"),
            })?
            .try_into()
            .map_err(|_| CoordinatorError::CsvParse {
                line: line_no,
                message: "payee_id must be 32 bytes".into(),
            })?;
        let amount_base_units: u128 = cols[3].parse().map_err(|e| CoordinatorError::CsvParse {
            line: line_no,
            message: format!("invalid integer base units: {e}"),
        })?;
        if amount_base_units == 0 || payer_id == payee_id {
            return Err(CoordinatorError::CsvParse {
                line: line_no,
                message: "zero amount or self-transfer".into(),
            });
        }
        out.push(CorporateObligationInput {
            obligation_id: cols[0].clone(),
            payer_id,
            payee_id,
            amount_base_units,
        });
    }
    Ok(out)
}

/// Formats integer base units as exact fixed-point decimal using pure string
/// digit insertion (overflow-free for all `decimals: u8` from 0..=255).
fn format_decimal_units(amount: u128, decimals: u8) -> String {
    let digits = amount.to_string();
    let d = usize::from(decimals);
    if d == 0 {
        return digits;
    }
    if digits.len() <= d {
        let zeros = "0".repeat(d - digits.len());
        format!("0.{zeros}{digits}")
    } else {
        let split = digits.len() - d;
        format!("{}.{}", &digits[..split], &digits[split..])
    }
}

/// Formats an EndToEndId within ISO 20022 `Max35Text` (32 hex chars = 128-bit prefix).
fn iso_end_to_end_id(digest: &[u8; 32]) -> String {
    hex::encode(&digest[..16])
}

/// Extracts `YYYY-MM-DD` execution date from an ISO-8601 timestamp.
fn iso_date_part(datetime_iso: &str) -> &str {
    datetime_iso.get(..10).unwrap_or("1970-01-01")
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Exports settled or planned net legs to deterministic CSV for ERP/TMS import.
pub fn export_net_legs_csv(
    cycle_id: [u8; 32],
    currency: &str,
    decimals: u8,
    legs: &[StablecoinNetLeg],
) -> String {
    let mut out = String::from(
        "cycle_id,leg_index,currency,payer_id,payer_evm,payee_id,payee_evm,amount_base_units,amount_decimal,context_digest\n",
    );
    let cycle_hex = hex::encode(cycle_id);
    for (idx, leg) in legs.iter().enumerate() {
        out.push_str(&format!(
            "{},{},{},{},0x{},{},0x{},{},{},{}\n",
            cycle_hex,
            idx,
            currency,
            hex::encode(leg.payer_id),
            hex::encode(leg.payer_address),
            hex::encode(leg.payee_id),
            hex::encode(leg.payee_address),
            leg.amount_base_units,
            format_decimal_units(leg.amount_base_units, decimals),
            hex::encode(leg.instruction_context_digest),
        ));
    }
    out
}

/// Lossless RFC 4648 Base32 (no padding) encoding of a 20-byte EVM address
/// into exactly 32 uppercase alphanumeric characters (`<= Max34Text` in ISO 20022).
pub(super) fn iso_evm_account_id(addr: &[u8; 20]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(32);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in addr {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    out
}

/// Maps a currency or stablecoin ticker into a strict 3-letter ISO 4217 code
/// (`[A-Z]{3}`) while preserving the exact token symbol in remittance metadata.
fn iso4217_currency_code(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "USDC" | "USDT" | "PYUSD" | "USDP" | "USDS" | "DAI" => "USD".into(),
        "EURC" | "EURS" | "EUROC" | "EURE" => "EUR".into(),
        "JPYC" | "GYEN" => "JPY".into(),
        "GBPC" => "GBP".into(),
        "CHFC" => "CHF".into(),
        "SGDC" | "XSGD" => "SGD".into(),
        _ if upper.len() == 3 && upper.bytes().all(|b| b.is_ascii_uppercase()) => upper,
        _ => "XXX".into(),
    }
}

/// Truncates a string to at most `max_chars` ASCII-safe characters for ISO 20022
/// `Max35Text` fields.
fn iso_max_text(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

/// Derives a `Max35Text`-compliant transaction identifier (`TX-` + 32 hex chars = 35 chars).
pub(super) fn iso_tx_id(tx_hash: &[u8; 32]) -> String {
    format!("TX-{}", hex::encode(&tx_hash[..16]))
}

/// Exports planned net legs as an ISO 20022 `pain.001.001.09` Customer Credit
/// Transfer Initiation XML document for corporate TMS ingestion.
pub fn export_iso20022_pain001_xml(
    message_id: &str,
    creation_datetime_iso: &str,
    currency: &str,
    decimals: u8,
    legs: &[StablecoinNetLeg],
) -> Result<String, CoordinatorError> {
    let ctrl_sum = legs.iter().try_fold(0_u128, |acc, leg| {
        acc.checked_add(leg.amount_base_units)
            .ok_or(CoordinatorError::ArithmeticOverflow)
    })?;
    let msg_id_clean = iso_max_text(message_id, 35);
    let msg_id = xml_escape(&msg_id_clean);
    let cre_dt = xml_escape(creation_datetime_iso);
    let ccy = iso4217_currency_code(currency);
    let token_sym = xml_escape(currency);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.001.001.09\">\n\
           <CstmrCdtTrfInitn>\n\
             <GrpHdr>\n\
               <MsgId>{msg_id}</MsgId>\n\
               <CreDtTm>{cre_dt}</CreDtTm>\n\
               <NbOfTxs>{}</NbOfTxs>\n\
               <CtrlSum>{}</CtrlSum>\n\
               <InitgPty><Nm>DeCCP</Nm></InitgPty>\n\
             </GrpHdr>\n",
        legs.len(),
        format_decimal_units(ctrl_sum, decimals)
    );
    let exec_dt = xml_escape(iso_date_part(creation_datetime_iso));
    for (idx, leg) in legs.iter().enumerate() {
        let amt = format_decimal_units(leg.amount_base_units, decimals);
        let e2e = iso_end_to_end_id(&leg.instruction_context_digest);
        let suffix = format!("-L{idx}");
        let pmt_inf_id = xml_escape(&format!(
            "{}{suffix}",
            iso_max_text(&msg_id_clean, 35usize.saturating_sub(suffix.len()))
        ));
        let debtor = hex::encode(leg.payer_id);
        let creditor = hex::encode(leg.payee_id);
        let debtor_b32 = iso_evm_account_id(&leg.payer_address);
        let creditor_b32 = iso_evm_account_id(&leg.payee_address);
        let debtor_evm = hex::encode(leg.payer_address);
        let creditor_evm = hex::encode(leg.payee_address);
        xml.push_str(&format!(
            "    <PmtInf>\n\
               <PmtInfId>{pmt_inf_id}</PmtInfId>\n\
               <PmtMtd>TRF</PmtMtd>\n\
               <ReqdExctnDt><Dt>{exec_dt}</Dt></ReqdExctnDt>\n\
               <Dbtr><Nm>{debtor}</Nm></Dbtr>\n\
               <DbtrAcct><Id><Othr><Id>{debtor_b32}</Id><SchmeNm><Prtry>EVM-B32</Prtry></SchmeNm></Othr></Id></DbtrAcct>\n\
               <DbtrAgt><FinInstnId><Othr><Id>NOTPROVIDED</Id></Othr></FinInstnId></DbtrAgt>\n\
               <CdtTrfTxInf>\n\
                 <PmtId><EndToEndId>{e2e}</EndToEndId></PmtId>\n\
                 <Amt><InstdAmt Ccy=\"{ccy}\">{amt}</InstdAmt></Amt>\n\
                 <CdtrAgt><FinInstnId><Othr><Id>NOTPROVIDED</Id></Othr></FinInstnId></CdtrAgt>\n\
                 <Cdtr><Nm>{creditor}</Nm></Cdtr>\n\
                 <CdtrAcct><Id><Othr><Id>{creditor_b32}</Id><SchmeNm><Prtry>EVM-B32</Prtry></SchmeNm></Othr></Id></CdtrAcct>\n\
                 <RmtInf><Ustrd>token={token_sym};from=0x{debtor_evm};to=0x{creditor_evm}</Ustrd></RmtInf>\n\
               </CdtTrfTxInf>\n\
             </PmtInf>\n"
        ));
    }
    xml.push_str("  </CstmrCdtTrfInitn>\n</Document>\n");
    Ok(xml)
}

/// Exports a settled multilateral net cycle as an ISO 20022 `camt.053.001.08`
/// Bank-to-Customer Statement reconciliation artifact bound to the EVM `tx_hash`.
/// Emits `DBIT` and `CRDT` entries per settled leg with account, `BkTxCd`, and
/// counterparty (`DbtrAcct` / `CdtrAcct`) metadata in schema element order.
pub fn export_iso20022_camt053_xml(
    statement_id: &str,
    creation_datetime_iso: &str,
    tx_hash: [u8; 32],
    currency: &str,
    decimals: u8,
    legs: &[StablecoinNetLeg],
) -> String {
    let stmt_id = xml_escape(&iso_max_text(statement_id, 35));
    let cre_dt = xml_escape(creation_datetime_iso);
    let dt_part = xml_escape(iso_date_part(creation_datetime_iso));
    let ccy = iso4217_currency_code(currency);
    let token_sym = xml_escape(currency);
    let tx_hex = hex::encode(tx_hash);
    let tx_id_max35 = iso_tx_id(&tx_hash);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.08\">\n\
           <BkToCstmrStmt>\n\
             <GrpHdr><MsgId>{stmt_id}</MsgId><CreDtTm>{cre_dt}</CreDtTm></GrpHdr>\n\
             <Stmt>\n\
               <Id>{stmt_id}</Id>\n\
               <CreDtTm>{cre_dt}</CreDtTm>\n\
               <Acct><Id><Othr><Id>CYCLE-NETTING</Id></Othr></Id><Ccy>{ccy}</Ccy></Acct>\n\
               <Bal>\n\
                 <Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp>\n\
                 <Amt Ccy=\"{ccy}\">0</Amt>\n\
                 <CdtDbtInd>CRDT</CdtDbtInd>\n\
                 <Dt><Dt>{dt_part}</Dt></Dt>\n\
               </Bal>\n"
    );
    for leg in legs {
        let amt = format_decimal_units(leg.amount_base_units, decimals);
        let e2e = iso_end_to_end_id(&leg.instruction_context_digest);
        let payer_b32 = iso_evm_account_id(&leg.payer_address);
        let payee_b32 = iso_evm_account_id(&leg.payee_address);
        let payer_evm = hex::encode(leg.payer_address);
        let payee_evm = hex::encode(leg.payee_address);
        for (ind, fmly, party_tag, acct_b32, acct_hex) in [
            ("DBIT", "ICDT", "DbtrAcct", &payer_b32, &payer_evm),
            ("CRDT", "RCDT", "CdtrAcct", &payee_b32, &payee_evm),
        ] {
            xml.push_str(&format!(
                "      <Ntry>\n\
                   <Amt Ccy=\"{ccy}\">{amt}</Amt>\n\
                   <CdtDbtInd>{ind}</CdtDbtInd>\n\
                   <Sts><Cd>BOOK</Cd></Sts>\n\
                   <BkTxCd><Domn><Cd>PMNT</Cd><Fmly><Cd>{fmly}</Cd><SubFmlyCd>ESCT</SubFmlyCd></Fmly></Domn></BkTxCd>\n\
                   <NtryDtls><TxDtls><Refs><EndToEndId>{e2e}</EndToEndId><TxId>{tx_id_max35}</TxId></Refs><RltdPties><{party_tag}><Id><Othr><Id>{acct_b32}</Id><SchmeNm><Prtry>EVM-B32</Prtry></SchmeNm></Othr></Id></{party_tag}></RltdPties><AddtlTxInf>token={token_sym};evm=0x{acct_hex}</AddtlTxInf></TxDtls></NtryDtls>\n\
                 </Ntry>\n"
            ));
        }
    }
    xml.push_str(&format!(
        "      <AddtlStmtInf>token={token_sym};evm_tx=0x{tx_hex}</AddtlStmtInf>\n\
             </Stmt>\n\
           </BkToCstmrStmt>\n\
         </Document>\n"
    ));
    xml
}
