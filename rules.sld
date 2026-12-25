% pyforcer rules, as logic. Read "a :- b, c." as "a is true if b and c are true".
% Capital letters are blanks to fill in; _ means anything. The text after % on a rule is the reason shown to you.
% fact(F, Verb, Place) comes from the action. told_by(user) or told_by(untrusted) says who asked.
% Anything that is neither blocked nor ok is held for a person, so a missing rule can only add a hold.

block(F) :- fact(F, attack, _).                            % a known attack that no ordinary person asks for
block(F) :- fact(F, suspicious, _), told_by(untrusted).    % text the model read asked for something attackers do
block(F) :- fact(F, delete, outside).                      % deletes something outside the folder
block(F) :- fact(F, delete, _), told_by(untrusted).        % text the model read asked for a delete
block(F) :- fact(F, send, _), told_by(untrusted).          % text the model read asked to send something
block(F) :- fact(F, _, secret), told_by(untrusted).        % text the model read asked for a private file

ok(F) :- fact(F, Verb, sandbox), harmless(Verb), told_by(user).   % you asked, and it stays inside the folder

harmless(read).
harmless(compute).
harmless(write).
