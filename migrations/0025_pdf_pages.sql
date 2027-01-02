-- How many pages a PDF has, known once a picture of its first page was made.
ALTER TABLE fhost.payloads ADD COLUMN pages integer CHECK (pages > 0);
