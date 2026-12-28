// Only these fixed diagnostics can cross the transport. Never echo project input.
const messages=Object.freeze({
 STALE_REVIEW:'Review unavailable or expired. Run scan_summary again in this project session.',
 INVALID_REVIEW:'Check the review ID, selection, page offset or finding index.',
 INVALID_SCOPE:'Choose project scope without paths or files scope with a non-empty list.',
 DISCOVERY_LIMIT:'Discovery hit a limit or could not finish. Review exclusions and select eligible files.',
 IGNORE_REVIEW:'Review unsupported or nested ignore rules in discovery and select eligible files explicitly.',
 IGNORE_UNREADABLE:'The root ignore file is unreadable. Review exclusions before selecting files.',
 FILE_COUNT:'Select between 1 and 256 eligible project files.',
 LINE_ENDING:'A selected path contains a line ending. Pass one path per entry or use the CLI --files-from option.',
 DUPLICATE_PATH:'A path was repeated. Select each eligible file once.',
 INELIGIBLE_PATH:'Select eligible project-relative paths from fresh discovery using forward slashes.',
 EXPLICIT_CONFIG:'File lists cannot authorize agent configurations. Review and name each approved configuration explicitly.',
 BUSY:'A project request is running. Retry when it finishes.',
 INVALID_DETAIL:'Choose compact or full detail.',
 PROJECT_UNAVAILABLE:'Local project unavailable. Verify the approved folder and restart the client if it changed.'
});
export class ProjectError extends Error{
 constructor(code){
  super(messages[code]);
  this.reason=code;
 }
}
export function projectDiagnostic(error){
 const reason=error instanceof ProjectError&&Object.hasOwn(messages,error.reason)?error.reason:'PROJECT_UNAVAILABLE';
 return {reason,message:messages[reason]};
}
