# Filter a pg_dump plain-format stream for restore into an older server.
#
# pg_dump newer than the server emits header lines an older server/psql
# rejects under ON_ERROR_STOP: SET transaction_timeout (PG17+; PG16 answers
# "unrecognized configuration parameter") and the \restrict/\unrestrict
# psql meta-commands. Drop exactly those, and only those, from the restore
# stream -- never from the artifact, so manifest checksums stay valid.
# SET/\restrict are dropped only in the header (before the first real
# instruction) and \unrestrict only as a whole line outside COPY data, so
# identical-looking data rows survive. Everything else, including unknown
# SET parameters and real errors, reaches psql untouched and still fails.
#
# This file is the single shell-side implementation: scripts/restore.sh
# runs it with awk -f. db/backup_restore_e2e_test.go mirrors it in Go
# (filterNewerPgDumpLines) for the round-trip test, and
# TestFilterDumpStreamConformance proves both produce the same output on
# a shared corpus (header, COPY data, CRLF, edge spellings). Keep the two
# in step; the conformance test fails if they drift.
#
# Matching ignores a trailing CR (CRLF dumps); kept lines are printed
# byte-identical apart from awk terminating a final unterminated line.
BEGIN { header = 1; copy = 0 }
{
  line = $0
  sub(/\r$/, "", line)
  if (copy) {
    print
    if (line == "\\.") copy = 0
    next
  }
  if (header && line ~ /^SET[[:space:]]+transaction_timeout[[:space:]]*=/) next
  if (header && line ~ /^\\restrict([[:space:]]|$)/) next
  if (header && line !~ /^[[:space:]]*$/ && line !~ /^--/ &&
      line !~ /^SET[[:space:]]/ &&
      line !~ /^SELECT[[:space:]]+pg_catalog\.set_config\(/) header = 0
  if (!header && line ~ /^\\unrestrict([[:space:]]|$)/) next
  if (line ~ /^COPY[[:space:]].*[[:space:]]FROM[[:space:]]+stdin;/) copy = 1
  print
}
