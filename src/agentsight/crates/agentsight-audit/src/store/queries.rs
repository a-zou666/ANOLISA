use super::*;

impl AuditStore {
    /// Groups all events by one approved indexed column.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::InvalidFilter`] for unknown fields.
    pub fn count_by(&self, field: &str) -> Result<Vec<AuditCountBy>, AuditError> {
        let sql = match field {
            "event_type" => {
                "SELECT COALESCE(event_type, 'unknown'), COUNT(*) FROM security_events GROUP BY COALESCE(event_type, 'unknown') ORDER BY COUNT(*) DESC"
            }
            "result" => {
                "SELECT COALESCE(result, 'unknown'), COUNT(*) FROM security_events GROUP BY COALESCE(result, 'unknown') ORDER BY COUNT(*) DESC"
            }
            "policy_id" => {
                "SELECT COALESCE(policy_id, 'unknown'), COUNT(*) FROM security_events GROUP BY COALESCE(policy_id, 'unknown') ORDER BY COUNT(*) DESC"
            }
            "destination_class" => {
                "SELECT COALESCE(destination_class, 'unknown'), COUNT(*) FROM security_events GROUP BY COALESCE(destination_class, 'unknown') ORDER BY COUNT(*) DESC"
            }
            _ => return Err(AuditError::InvalidFilter(field.into())),
        };
        let conn = self.connection()?;
        let mut statement = conn.prepare(sql)?;
        let rows = statement.query_map([], |row| {
            Ok(AuditCountBy {
                key: row.get(0)?,
                count: row.get(1)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Returns aggregate totals without deserializing event payloads.
    ///
    /// # Errors
    ///
    /// Returns a typed database error when the summary query fails.
    pub fn summary(&self) -> Result<AuditSummary, AuditError> {
        self.summary_filtered(&AuditEventFilter::default())
    }

    /// Returns aggregate totals over the complete filtered result set.
    ///
    /// Pagination fields are ignored because aggregates describe every match.
    ///
    /// The evidence-loss total reads the persisted enforcement state code, not
    /// the serialized event text: an Agent display name or a policy identifier
    /// that happens to spell the code names an identity, not lost evidence.
    /// Malformed persisted JSON is skipped rather than failing the aggregate.
    ///
    /// # Errors
    ///
    /// Returns a typed database, timestamp, or lock error.
    pub fn summary_filtered(&self, filter: &AuditEventFilter) -> Result<AuditSummary, AuditError> {
        let binding_id = filter.binding_id.map(|value| value.to_string());
        self.connection()?
            .query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(CASE WHEN event_type = 'policy_decision'
                                          AND result = 'blocked'
                                     THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN event_type = 'enforcement_state'
                                          AND json_valid(event_json)
                                          AND json_extract(event_json, '$.event.code')
                                              = 'evidence_loss'
                                     THEN 1 ELSE 0 END), 0)
                 FROM security_events
                 WHERE (?1 IS NULL OR occurred_at_ns >= ?1)
                   AND (?2 IS NULL OR occurred_at_ns <= ?2)
                   AND (?3 IS NULL OR event_type = ?3)
                   AND (?4 IS NULL OR result = ?4)
                   AND (?5 IS NULL OR policy_id = ?5)
                   AND (?6 IS NULL OR agent_id = ?6)
                   AND (?7 IS NULL OR session_id = ?7)
                   AND (?8 IS NULL OR binding_id = ?8)",
                params![
                    filter.start_ns.map(sqlite_time).transpose()?,
                    filter.end_ns.map(sqlite_time).transpose()?,
                    filter.event_type,
                    filter.result,
                    filter.policy_id,
                    filter.agent_id,
                    filter.session_id,
                    binding_id,
                ],
                |row| {
                    Ok(AuditSummary {
                        total_events: row.get(0)?,
                        blocked_events: row.get(1)?,
                        evidence_loss_events: row.get(2)?,
                    })
                },
            )
            .map_err(Into::into)
    }

    /// Groups the complete filtered event set into a bounded session page.
    ///
    /// # Errors
    ///
    /// Returns a typed database, timestamp, stored-data, or lock error.
    pub fn list_sessions(&self, filter: &AuditEventFilter) -> Result<AuditSessionPage, AuditError> {
        const FILTER: &str = "session_id IS NOT NULL
            AND (?1 IS NULL OR occurred_at_ns >= ?1)
            AND (?2 IS NULL OR occurred_at_ns <= ?2)
            AND (?3 IS NULL OR event_type = ?3)
            AND (?4 IS NULL OR result = ?4)
            AND (?5 IS NULL OR policy_id = ?5)
            AND (?6 IS NULL OR agent_id = ?6)
            AND (?7 IS NULL OR session_id = ?7)
            AND (?8 IS NULL OR binding_id = ?8)";
        let limit = filter.limit.clamp(1, 1_000);
        let offset = filter.offset.max(0);
        let binding_id = filter.binding_id.map(|value| value.to_string());
        let start_ns = filter.start_ns.map(sqlite_time).transpose()?;
        let end_ns = filter.end_ns.map(sqlite_time).transpose()?;
        let conn = self.connection()?;
        let total_sql = format!(
            "SELECT COUNT(*) FROM (
                SELECT session_id FROM security_events WHERE {FILTER} GROUP BY session_id
             )"
        );
        let total = conn.query_row(
            &total_sql,
            params![
                start_ns,
                end_ns,
                filter.event_type,
                filter.result,
                filter.policy_id,
                filter.agent_id,
                filter.session_id,
                binding_id,
            ],
            |row| row.get::<_, i64>(0),
        )?;
        let page_sql = format!(
            "SELECT session_id, MIN(occurred_at_ns), MAX(occurred_at_ns), COUNT(*)
             FROM security_events
             WHERE {FILTER}
             GROUP BY session_id
             ORDER BY MAX(occurred_at_ns) DESC, session_id ASC
             LIMIT ?9 OFFSET ?10"
        );
        let mut statement = conn.prepare(&page_sql)?;
        let rows = statement.query_map(
            params![
                start_ns,
                end_ns,
                filter.event_type,
                filter.result,
                filter.policy_id,
                filter.agent_id,
                filter.session_id,
                binding_id,
                limit as i64,
                offset,
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )?;
        let mut items = Vec::new();
        for row in rows {
            let (session_id, first_seen_ns, last_seen_ns, security_event_count) = row?;
            items.push(AuditSession {
                session_id,
                first_seen_ns: unsigned(first_seen_ns, "first_seen_ns")?,
                last_seen_ns: unsigned(last_seen_ns, "last_seen_ns")?,
                security_event_count: unsigned(security_event_count, "security_event_count")?,
            });
        }
        Ok(AuditSessionPage {
            items,
            total: unsigned(total, "session_total")?,
            limit,
            offset,
        })
    }

    /// Creates or updates one idempotent risk case and its evidence links.
    ///
    /// # Errors
    ///
    /// Returns a typed database, timestamp, stored-data, or lock error.
    pub fn upsert_case(&self, case: &RiskCase, evidence_ids: &[Uuid]) -> Result<Uuid, AuditError> {
        let mut conn = self.connection()?;
        let transaction = conn.transaction()?;
        transaction.execute(
            "INSERT INTO risk_cases (
                case_id, correlation_key, policy_id, policy_revision, agent_id, session_id,
                severity, risk_score, status, blocked, opened_at_ns, updated_at_ns, summary
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(correlation_key) DO UPDATE SET
                severity = CASE
                    WHEN CASE excluded.severity
                        WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                        WHEN 'medium' THEN 2 ELSE 1 END
                      > CASE risk_cases.severity
                        WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                        WHEN 'medium' THEN 2 ELSE 1 END
                    THEN excluded.severity ELSE risk_cases.severity END,
                risk_score = MAX(risk_cases.risk_score, excluded.risk_score),
                blocked = MAX(risk_cases.blocked, excluded.blocked),
                updated_at_ns = MAX(risk_cases.updated_at_ns, excluded.updated_at_ns),
                summary = CASE
                    WHEN excluded.updated_at_ns >= risk_cases.updated_at_ns
                    THEN excluded.summary ELSE risk_cases.summary END",
            params![
                case.case_id.to_string(),
                case.correlation_key,
                case.policy_id,
                sqlite_time(case.policy_revision)?,
                case.agent_id,
                case.session_id,
                risk_severity(case.severity),
                i64::from(case.risk_score),
                risk_status(case.status),
                i64::from(case.blocked),
                sqlite_time(case.opened_at_ns)?,
                sqlite_time(case.updated_at_ns)?,
                case.summary,
            ],
        )?;
        let stored_case_id: String = transaction.query_row(
            "SELECT case_id FROM risk_cases WHERE correlation_key = ?1",
            [&case.correlation_key],
            |row| row.get(0),
        )?;
        let next_position: i64 = transaction.query_row(
            "SELECT COALESCE(MAX(position) + 1, 0)
             FROM risk_evidence_links WHERE case_id = ?1",
            [&stored_case_id],
            |row| row.get(0),
        )?;
        for (position, event_id) in evidence_ids.iter().enumerate() {
            transaction.execute(
                "INSERT OR IGNORE INTO risk_evidence_links (case_id, event_id, position)
                 VALUES (?1, ?2, ?3)",
                params![
                    stored_case_id,
                    event_id.to_string(),
                    next_position + position as i64
                ],
            )?;
        }
        transaction.commit()?;
        parse_uuid(&stored_case_id)
    }

    /// Lists newest risk cases with bounded pagination.
    ///
    /// # Errors
    ///
    /// Returns a typed database, stored-data, or lock error.
    pub fn list_cases(
        &self,
        limit: usize,
        offset: i64,
        agent_id: Option<&str>,
        status: Option<&str>,
        blocked: Option<bool>,
    ) -> Result<Vec<RiskCase>, AuditError> {
        let conn = self.connection()?;
        let mut conditions = Vec::new();
        let mut params_vec: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
        if let Some(id) = agent_id {
            conditions.push("agent_id = ?".to_string());
            params_vec.push(Box::new(id.to_string()));
        }
        if let Some(s) = status {
            conditions.push("status = ?".to_string());
            params_vec.push(Box::new(s.to_string()));
        }
        if let Some(b) = blocked {
            conditions.push("blocked = ?".to_string());
            params_vec.push(Box::new(b as i64));
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let sql = format!(
            "SELECT case_id, correlation_key, policy_id, policy_revision, agent_id, session_id,
                    severity, risk_score, status, blocked, opened_at_ns, updated_at_ns, summary
             FROM risk_cases
             {where_clause}
             ORDER BY updated_at_ns DESC, case_id ASC
             LIMIT ? OFFSET ?"
        );
        params_vec.push(Box::new(limit.clamp(1, 1_000) as i64));
        params_vec.push(Box::new(offset.max(0)));
        let mut statement = conn.prepare(&sql)?;
        let param_refs: Vec<&dyn rusqlite::types::ToSql> =
            params_vec.iter().map(|p| p.as_ref()).collect();
        let row_mapper = |row: &rusqlite::Row<'_>| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
                row.get::<_, i64>(11)?,
                row.get::<_, String>(12)?,
            ))
        };
        let rows = statement.query_map(param_refs.as_slice(), row_mapper)?;
        rows.map(|row| row.map_err(Into::into).and_then(risk_case_from_row))
            .collect()
    }

    /// Returns the complete number of correlated risk cases.
    ///
    /// # Errors
    ///
    /// Returns a typed database, stored-data, or lock error.
    pub fn case_count(
        &self,
        agent_id: Option<&str>,
        status: Option<&str>,
        blocked: Option<bool>,
    ) -> Result<u64, AuditError> {
        let conn = self.connection()?;
        let mut conditions = Vec::new();
        let mut params_vec: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
        if let Some(id) = agent_id {
            conditions.push("agent_id = ?".to_string());
            params_vec.push(Box::new(id.to_string()));
        }
        if let Some(s) = status {
            conditions.push("status = ?".to_string());
            params_vec.push(Box::new(s.to_string()));
        }
        if let Some(b) = blocked {
            conditions.push("blocked = ?".to_string());
            params_vec.push(Box::new(b as i64));
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let sql = format!("SELECT COUNT(*) FROM risk_cases {where_clause}");
        let param_refs: Vec<&dyn rusqlite::types::ToSql> =
            params_vec.iter().map(|p| p.as_ref()).collect();
        let count: i64 = conn.query_row(&sql, param_refs.as_slice(), |row| row.get(0))?;
        unsigned(count, "case_total")
    }

    /// Returns complete risk-case totals independent of list pagination.
    ///
    /// # Errors
    ///
    /// Returns a typed database, stored-data, or lock error.
    pub fn case_summary(&self) -> Result<RiskCaseSummary, AuditError> {
        let (total, open, blocked): (i64, i64, i64) = self.connection()?.query_row(
            "SELECT COUNT(*),
                        COALESCE(SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN blocked != 0 THEN 1 ELSE 0 END), 0)
                 FROM risk_cases",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        Ok(RiskCaseSummary {
            total: unsigned(total, "case_total")?,
            open: unsigned(open, "case_open")?,
            blocked: unsigned(blocked, "case_blocked")?,
        })
    }

    /// Returns a mapping from `(agent_id, policy_id, policy_revision)` to the most recent case ID.
    ///
    /// # Errors
    ///
    /// Returns a typed database, stored-data, or lock error.
    pub fn case_index_by_agent_policy(
        &self,
    ) -> Result<HashMap<(String, String, String), Uuid>, AuditError> {
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            "SELECT agent_id, policy_id, CAST(policy_revision AS TEXT), case_id \
             FROM risk_cases ORDER BY updated_at_ns DESC",
        )?;
        let mut index = HashMap::new();
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (agent_id, policy_id, policy_revision, case_id_str) = row?;
            let case_id = uuid::Uuid::parse_str(&case_id_str)
                .map_err(|_| AuditError::InvalidData(format!("bad case_id: {case_id_str}")))?;
            index
                .entry((agent_id, policy_id, policy_revision))
                .or_insert(case_id);
        }
        Ok(index)
    }

    /// Returns a mapping from `event_id` to the `case_id` that contains it,
    /// using the precise `risk_evidence_links` table. Only events that are
    /// actually linked to a case appear in the result.
    ///
    /// # Errors
    ///
    /// Returns a typed database, stored-data, or lock error.
    pub fn case_ids_for_events(
        &self,
        event_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Uuid>, AuditError> {
        if event_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let conn = self.connection()?;
        // SQLite limit on host parameters is 999 by default; batch if needed.
        let mut result = HashMap::with_capacity(event_ids.len());
        for chunk in event_ids.chunks(500) {
            let placeholders: String = chunk.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            let sql = format!(
                "SELECT event_id, case_id FROM risk_evidence_links WHERE event_id IN ({placeholders})"
            );
            let mut stmt = conn.prepare(&sql)?;
            let params: Vec<String> = chunk.iter().map(|id| id.to_string()).collect();
            let param_refs: Vec<&dyn rusqlite::types::ToSql> = params
                .iter()
                .map(|s| s as &dyn rusqlite::types::ToSql)
                .collect();
            let rows = stmt.query_map(param_refs.as_slice(), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (eid_str, cid_str) = row?;
                let eid = Uuid::parse_str(&eid_str)
                    .map_err(|_| AuditError::InvalidData(format!("bad event_id: {eid_str}")))?;
                let cid = Uuid::parse_str(&cid_str)
                    .map_err(|_| AuditError::InvalidData(format!("bad case_id: {cid_str}")))?;
                result.insert(eid, cid);
            }
        }
        Ok(result)
    }

    /// Loads one risk case with immutable evidence in correlation order.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::MissingCase`] when absent, or a typed
    /// database, serialization, stored-data, or lock error.
    pub fn case_detail(&self, case_id: Uuid) -> Result<RiskCaseDetail, AuditError> {
        let conn = self.connection()?;
        let row = conn
            .query_row(
                "SELECT case_id, correlation_key, policy_id, policy_revision, agent_id,
                        session_id, severity, risk_score, status, blocked, opened_at_ns,
                        updated_at_ns, summary
                 FROM risk_cases WHERE case_id = ?1",
                [case_id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, i64>(10)?,
                        row.get::<_, i64>(11)?,
                        row.get::<_, String>(12)?,
                    ))
                },
            )
            .optional()?
            .ok_or(AuditError::MissingCase(case_id))?;
        let case = risk_case_from_row(row)?;
        let linked_evidence_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM risk_evidence_links WHERE case_id = ?1",
            [case_id.to_string()],
            |row| row.get(0),
        )?;
        let mut statement = conn.prepare(
            "SELECT events.event_json
             FROM risk_evidence_links AS links
             JOIN security_events AS events ON events.event_id = links.event_id
             WHERE links.case_id = ?1
             ORDER BY links.position ASC",
        )?;
        let rows = statement.query_map([case_id.to_string()], |row| row.get::<_, String>(0))?;
        let mut evidence = Vec::new();
        for row in rows {
            evidence.push(serde_json::from_str(&row?)?);
        }
        if linked_evidence_count != evidence.len() as i64 {
            return Err(AuditError::InvalidData(format!(
                "risk case {case_id} has {linked_evidence_count} evidence links but only {} stored events",
                evidence.len()
            )));
        }
        Ok(RiskCaseDetail { case, evidence })
    }

    /// Updates the human review state without changing immutable policy provenance.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::MissingCase`] when absent, or a typed
    /// database, timestamp, stored-data, or lock error.
    pub fn review_case(
        &self,
        case_id: Uuid,
        status: RiskCaseStatus,
        updated_at_ns: u64,
    ) -> Result<RiskCase, AuditError> {
        let changed = self.connection()?.execute(
            "UPDATE risk_cases SET status = ?1, updated_at_ns = ?2 WHERE case_id = ?3",
            params![
                risk_status(status),
                sqlite_time(updated_at_ns)?,
                case_id.to_string(),
            ],
        )?;
        if changed == 0 {
            return Err(AuditError::MissingCase(case_id));
        }
        Ok(self.case_detail(case_id)?.case)
    }
}
