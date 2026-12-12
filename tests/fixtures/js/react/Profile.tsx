import React from 'react'
import DOMPurify from 'dompurify'

interface ProfileProps {
  bio: string
}

export function Profile ({ bio }: ProfileProps): JSX.Element {
  // Vulnerable: unsanitized HTML injection.
  return (
    <div className="profile">
      <div dangerouslySetInnerHTML={{ __html: bio }} />
    </div>
  )
}

export function ProfileSafe ({ bio }: ProfileProps): JSX.Element {
  // Decoy: sanitized with DOMPurify before being rendered as raw HTML.
  const clean = DOMPurify.sanitize(bio)
  return (
    <div className="profile">
      <div dangerouslySetInnerHTML={{ __html: clean }} />
    </div>
  )
}
